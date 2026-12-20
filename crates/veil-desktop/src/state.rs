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
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
#[cfg(test)]
use veil_cli::envelope_codec::RecipientDevicePublicKey;
use veil_cli::envelope_codec::{
    WORKSPACE_MANIFEST_RESOURCE_ID, find_active_device_envelope, manifest_resource_attr_key,
    unwrap_file_dek_from_server, wrap_file_dek_for_server,
};
use veil_cli::{
    CapabilityAccessMode, CliClock, CliError, DirectoryDeviceView, EncryptedDeviceKeystore,
    EpochVerificationMode, LocalSession, SESSION_SCHEMA_VERSION, SecretText, SessionProfileDto,
    SessionStore, UnlockedDeviceKeypair, VeilApiClient, VerificationGateError,
    WorkspaceRoleAssignmentDto, WorkspaceStateStore, WrappedEnvelopeInputDto,
    ephemeral_retrieve_verified, fetch_and_verify_workspace_authority, update_authority_pin_fields,
    verify_recipient_devices_against_roster,
};
use veil_core::{
    ClientEnvironmentConfig, DeviceId, ResourceId, UserId, WorkspaceId,
    is_workspace_manifest_resource_id,
};
use veil_crypto::{
    CipherSuite, CryptoError, DocumentMetadata, ENVELOPE_FORMAT_VERSION, KdfParams,
    KeyWrapAlgorithm, MemoryLockPolicy, OpaqueBlobName, PayloadKey, PurgeRegistry, Purgeable,
    SealedBlob, SharedSecretHandle, TerminationPurgeGuard, WorkspaceManifest, ZeroizingPlaintext,
    scrub_stack_frame,
};
use veil_sandbox::SandboxEnforcementMode;
use veil_storage::{
    BearerToken, BlobAddress, BlobHydrationState, BlobId, BlobMetadata, BoxFuture,
    GOOGLE_DRIVE_VEIL_ROOT_FOLDER, GoogleDriveConfig, GoogleDriveRoot, GoogleDriveStorageBackend,
    GoogleDriveTokenProvider, NEXTCLOUD_VEIL_ROOT_DIR, NextcloudSyncBackend, NextcloudSyncConfig,
    NextcloudWebDavAuth, NextcloudWebDavBackend, NextcloudWebDavConfig, OneDriveConfig,
    OneDriveDriveTarget, OneDriveStorageBackend, S3Credentials, S3StorageBackend, S3StorageConfig,
    SecretString, StaticBearerTokenProvider, StorageBackend, StorageError, VersionToken,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::display_protection::DisplayProtectionManager;
use crate::draft_store::{DraftStoreConfig, EncryptedDraftStore};
use crate::error::DesktopError;
use crate::ipc::{
    AppStatusDto, CloseDocumentSessionResponseDto, DocumentAccessGrantDto, DocumentAccessListDto,
    ListDocumentAccessRequest, ListWorkspaceEntriesRequest, LockSessionResponseDto, LoginRequest,
    LogoutResponseDto, OpenDocumentSessionDto, OpenDocumentSessionRequest,
    RevokeDocumentAccessRequest, RevokeDocumentAccessResponseDto, SessionStateDto,
    ShareDocumentResponseDto, ShareDocumentWithUserRequest, UnlockVaultRequest, VerifyTotpRequest,
    WorkspaceEntriesDto, WorkspaceEntryDto,
};
use crate::sandbox_posture::{
    DesktopSecurityPostureDto, SandboxPostureManager, SandboxSecurityConfig,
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

/// Maximum ciphertext byte size downloaded for an encrypted workspace manifest blob.
/// Matches `veil-crypto`'s 8 MiB encrypted manifest ceiling plus framing overhead.
pub(crate) const MAX_MANIFEST_BLOB_BYTES: usize = 8 * 1024 * 1024 + 64 * 1024;

/// Maximum ciphertext byte size downloaded for a single encrypted document blob.
/// Covers the 128 MiB view-only payload ceiling (`MAX_VIEW_ONLY_PAYLOAD_BYTES`) plus
/// AEAD chunk tags and encrypted metadata framing overhead.
pub(crate) const MAX_DOCUMENT_BLOB_BYTES: usize = 132 * 1024 * 1024;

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

/// Environment variable selecting the active blind storage backend
/// (`nextcloud`, `nextcloud-local`, `s3`, `onedrive`, or `gdrive`; defaults to `nextcloud`).
pub const ENV_STORAGE_BACKEND: &str = "VEIL_STORAGE_BACKEND";

/// Environment variable selecting the desktop keystore OS memory-pinning policy
/// (`required` / `strict` by default; `best_effort` to allow explicit unpinned fallback).
pub const ENV_KEYSTORE_MEMORY_LOCK_POLICY: &str = "VEIL_KEYSTORE_MEMORY_LOCK_POLICY";

/// Environment variable requiring signed ADR-005 §3.5.1 `BlobFreshnessCommitment` metadata
/// on every resource read (default `false` during migration; fails closed when `true`).
pub const ENV_REQUIRE_BLOB_COMMITMENTS: &str = "VEIL_REQUIRE_BLOB_COMMITMENTS";

/// Zeroizing [`GoogleDriveTokenProvider`] wrapper backed by [`BearerToken`] so Google Drive
/// bearer credentials get ASCII-graphic validation, `ZeroizeOnDrop`, and redacted `Debug`.
#[derive(Clone)]
struct ZeroizingGoogleDriveTokenProvider {
    token: BearerToken,
}

impl fmt::Debug for ZeroizingGoogleDriveTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingGoogleDriveTokenProvider")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl GoogleDriveTokenProvider for ZeroizingGoogleDriveTokenProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<Zeroizing<String>, StorageError>> {
        let token = Zeroizing::new(self.token.expose_secret().to_owned());
        Box::pin(async move { Ok(token) })
    }

    fn refresh_token<'a>(
        &'a self,
        _rejected_token: &'a str,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, StorageError>> {
        Box::pin(async {
            Err(StorageError::BackendUnavailable(
                "static Google Drive bearer token cannot be refreshed".to_owned(),
            ))
        })
    }
}

/// Active blind storage backend configuration wired into [`DesktopRuntimeConfig`] and
/// [`DesktopAppState`] (Story #91 AC5, Issue #126).
///
/// All credentials, Nextcloud App Passwords, and OAuth bearer tokens are wrapped in
/// zeroizing types (`SecretString`, `S3Credentials`, `BearerToken`) and strictly redacted
/// as `"[REDACTED]"` in [`fmt::Debug`] and error messages.
#[derive(Clone)]
pub enum StorageBackendConfig {
    /// Direct HTTPS Nextcloud `WebDAV` blind storage driver (`VEIL_STORAGE_BACKEND=nextcloud`, default).
    ///
    /// `None` represents an unconfigured startup state (`storage_configured == false`),
    /// allowing bare desktop startup to succeed while failing closed with an actionable
    /// [`DesktopError::Config`] before any storage operation.
    Nextcloud(Option<Box<NextcloudWebDavConfig>>),
    /// Opt-in local Nextcloud desktop sync directory driver (`VEIL_STORAGE_BACKEND=nextcloud-local`).
    NextcloudLocal {
        /// Optional sync root override; falls back to [`DesktopRuntimeConfig::sync_root`].
        sync_root: Option<PathBuf>,
    },
    /// Amazon S3 / S3-compatible object storage driver (`VEIL_STORAGE_BACKEND=s3`).
    S3(S3StorageConfig),
    /// Microsoft Graph `OneDrive` / `SharePoint` driver (`VEIL_STORAGE_BACKEND=onedrive`).
    OneDrive {
        /// Validated Microsoft Graph configuration.
        config: OneDriveConfig,
        /// Zeroized OAuth 2.0 bearer token (`[REDACTED]` in `Debug`).
        bearer_token: BearerToken,
    },
    /// Google Drive v3 API driver (`VEIL_STORAGE_BACKEND=gdrive`).
    GoogleDrive {
        /// Validated Google Drive v3 configuration.
        config: GoogleDriveConfig,
        /// Zeroized OAuth 2.0 bearer token (`[REDACTED]` in `Debug`).
        bearer_token: BearerToken,
    },
}

impl Default for StorageBackendConfig {
    fn default() -> Self {
        Self::Nextcloud(None)
    }
}

impl fmt::Debug for StorageBackendConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nextcloud(cfg) => f
                .debug_tuple("StorageBackendConfig::Nextcloud")
                .field(cfg)
                .finish(),
            Self::NextcloudLocal { sync_root } => f
                .debug_struct("StorageBackendConfig::NextcloudLocal")
                .field("sync_root", sync_root)
                .finish(),
            Self::S3(cfg) => f
                .debug_tuple("StorageBackendConfig::S3")
                .field(cfg)
                .finish(),
            Self::OneDrive { config, .. } => f
                .debug_struct("StorageBackendConfig::OneDrive")
                .field("config", config)
                .field("bearer_token", &"[REDACTED]")
                .finish(),
            Self::GoogleDrive { config, .. } => f
                .debug_struct("StorageBackendConfig::GoogleDrive")
                .field("config", config)
                .field("bearer_token", &"[REDACTED]")
                .finish(),
        }
    }
}

pub(crate) enum ConfiguredStorageBackend {
    NextcloudLocal(Arc<NextcloudSyncBackend>),
    NextcloudWebDav(Arc<NextcloudWebDavBackend>),
    Generic(Arc<dyn StorageBackend>),
}

impl Clone for ConfiguredStorageBackend {
    fn clone(&self) -> Self {
        match self {
            Self::NextcloudLocal(nc) => Self::NextcloudLocal(Arc::clone(nc)),
            Self::NextcloudWebDav(nc) => Self::NextcloudWebDav(Arc::clone(nc)),
            Self::Generic(b) => Self::Generic(Arc::clone(b)),
        }
    }
}

impl ConfiguredStorageBackend {
    fn as_dyn(&self) -> Arc<dyn StorageBackend> {
        match self {
            Self::NextcloudLocal(nc) => Arc::clone(nc) as Arc<dyn StorageBackend>,
            Self::NextcloudWebDav(nc) => Arc::clone(nc) as Arc<dyn StorageBackend>,
            Self::Generic(b) => Arc::clone(b),
        }
    }
}

fn contains_ascii_control(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn optional_env_no_control<F: Fn(&str) -> Option<OsString>>(
    lookup: &F,
    key: &str,
) -> Result<Option<String>, DesktopError> {
    let Some(raw_os) = lookup(key) else {
        return Ok(None);
    };
    let raw = raw_os.into_string().map_err(|_| {
        DesktopError::Config(format!("invalid {key}: contains non-UTF-8 characters"))
    })?;
    if contains_ascii_control(&raw) {
        return Err(DesktopError::Config(format!(
            "invalid {key}: ASCII control characters are not permitted"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

fn required_env_no_control<F: Fn(&str) -> Option<OsString>>(
    lookup: &F,
    key: &str,
) -> Result<String, DesktopError> {
    optional_env_no_control(lookup, key)?.ok_or_else(|| {
        DesktopError::Config(format!(
            "missing required environment variable `{key}` for configured storage backend"
        ))
    })
}

fn optional_secret_env_no_control<F: Fn(&str) -> Option<OsString>>(
    lookup: &F,
    key: &str,
) -> Result<Option<Zeroizing<String>>, DesktopError> {
    let Some(raw_os) = lookup(key) else {
        return Ok(None);
    };
    let raw = Zeroizing::new(raw_os.into_string().map_err(|_| {
        DesktopError::Config(format!("invalid {key}: contains non-UTF-8 characters"))
    })?);
    if contains_ascii_control(&raw) {
        return Err(DesktopError::Config(format!(
            "invalid {key}: ASCII control characters are not permitted"
        )));
    }
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.trim().is_empty() {
        return Err(DesktopError::Config(format!(
            "invalid {key}: must not be whitespace-only"
        )));
    }
    Ok(Some(raw))
}

fn load_custom_ca_pem_from_env<F: Fn(&str) -> Option<OsString>>(
    lookup: &F,
    env_key: &str,
) -> Result<Option<Vec<u8>>, DesktopError> {
    let Some(ca_path) = optional_env_no_control(lookup, env_key)? else {
        return Ok(None);
    };
    let pem_bytes = fs::read(&ca_path).map_err(|err| {
        DesktopError::Config(format!("failed to read {env_key} `{ca_path}`: {err}"))
    })?;
    let pem_str = std::str::from_utf8(&pem_bytes).map_err(|_| {
        DesktopError::Config(format!(
            "invalid {env_key} `{ca_path}`: custom CA bundle must be valid UTF-8 PEM"
        ))
    })?;
    let begin_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let has_valid_block = pem_str
        .find(begin_marker)
        .is_some_and(|start| pem_str[start + begin_marker.len()..].contains(end_marker));
    if !has_valid_block {
        return Err(DesktopError::Config(format!(
            "invalid {env_key} `{ca_path}`: missing PEM certificate markers (`{begin_marker}` / `{end_marker}`)"
        )));
    }
    Ok(Some(pem_bytes))
}

fn validate_no_control_or_whitespace_secret(label: &str, value: &str) -> Result<(), DesktopError> {
    if value.is_empty()
        || contains_ascii_control(value)
        || value.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(DesktopError::Config(format!(
            "invalid {label}: must be non-empty and free of whitespace or ASCII control characters"
        )));
    }
    Ok(())
}

fn validate_cloud_endpoint_url(
    label: &str,
    raw_url: &str,
    allow_insecure_http: bool,
    allow_insecure_env: &str,
) -> Result<(), DesktopError> {
    if raw_url.is_empty()
        || contains_ascii_control(raw_url)
        || raw_url.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(DesktopError::Config(format!(
            "invalid {label} URL: must be non-empty and free of whitespace or ASCII control characters"
        )));
    }
    let parsed = tauri::Url::parse(raw_url).map_err(|err| {
        // Never echo `raw_url` in error messages: it may contain embedded credentials.
        DesktopError::Config(format!("invalid {label} URL: {err}"))
    })?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(DesktopError::Config(format!(
                "invalid {label} URL: must use https:// (set {allow_insecure_env}=true only for local mock testing)"
            )));
        }
        _ => {
            let expected = if allow_insecure_http {
                "https:// or http://"
            } else {
                "https://"
            };
            return Err(DesktopError::Config(format!(
                "invalid {label} URL: unsupported scheme (expected {expected})"
            )));
        }
    }
    if !parsed.has_host() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(DesktopError::Config(format!(
            "invalid {label} URL: missing host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DesktopError::Config(format!(
            "invalid {label} URL: embedded userinfo credentials are not permitted"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(DesktopError::Config(format!(
            "invalid {label} URL: query parameters and fragments are not permitted"
        )));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let ip_str = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    ip_str
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Validates a direct Nextcloud `WebDAV` endpoint URL fail-closed: HTTPS-only by default,
/// permitting `http://` ONLY for loopback hosts when `allow_insecure_http` is explicitly enabled.
fn validate_nextcloud_webdav_url(
    raw_url: &str,
    allow_insecure_http: bool,
) -> Result<(), DesktopError> {
    validate_cloud_endpoint_url(
        "VEIL_NEXTCLOUD_URL",
        raw_url,
        allow_insecure_http,
        "VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP",
    )?;
    if allow_insecure_http {
        let parsed = tauri::Url::parse(raw_url).map_err(|err| {
            DesktopError::Config(format!("invalid VEIL_NEXTCLOUD_URL URL: {err}"))
        })?;
        if parsed.scheme() == "http" && !parsed.host_str().is_some_and(is_loopback_host) {
            return Err(DesktopError::Config(
                "invalid VEIL_NEXTCLOUD_URL URL: plaintext http:// with VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=true is only permitted for loopback hosts (localhost, 127.0.0.1, [::1]); use https://"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates desktop service endpoints (`VEIL_SERVER_URL`, `VEIL_NEXTCLOUD_URL`) fail-closed
/// without echoing raw URLs, credentials, or schemes in error messages.
fn validate_service_url(label: &str, raw_url: &str) -> Result<(), DesktopError> {
    if raw_url.is_empty()
        || contains_ascii_control(raw_url)
        || raw_url.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(DesktopError::Config(format!(
            "invalid {label} URL: must be non-empty and free of whitespace or ASCII control characters"
        )));
    }
    let parsed = tauri::Url::parse(raw_url).map_err(|err| {
        // Never echo `raw_url` in error messages: it may contain embedded credentials.
        DesktopError::Config(format!("invalid {label} URL: {err}"))
    })?;
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| DesktopError::Config(format!("invalid {label} URL: missing host")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        "http" => {
            return Err(DesktopError::Config(format!(
                "invalid {label} URL: plaintext http:// is only permitted for loopback hosts (localhost, 127.0.0.1, [::1]); use https://"
            )));
        }
        _ => {
            return Err(DesktopError::Config(format!(
                "invalid {label} URL: unsupported scheme (expected https:// or loopback http://)"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DesktopError::Config(format!(
            "invalid {label} URL: embedded userinfo credentials are not permitted"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(DesktopError::Config(format!(
            "invalid {label} URL: query parameters and fragments are not permitted"
        )));
    }
    Ok(())
}

fn parse_env_bool<F: Fn(&str) -> Option<OsString>>(
    lookup: &F,
    key: &str,
    default: bool,
) -> Result<bool, DesktopError> {
    match optional_env_no_control(lookup, key)? {
        None => Ok(default),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            other => Err(DesktopError::Config(format!(
                "invalid boolean value `{other}` for `{key}`; expected true/false/1/0"
            ))),
        },
    }
}

fn validate_google_drive_config(config: &GoogleDriveConfig) -> Result<(), DesktopError> {
    match &config.root {
        GoogleDriveRoot::AppDataFolder => {}
        GoogleDriveRoot::DriveFolder { folder_name } => {
            if folder_name.trim().is_empty()
                || folder_name.contains('/')
                || folder_name.contains('\\')
                || folder_name.chars().any(char::is_control)
            {
                return Err(DesktopError::Config(
                    "invalid VEIL_GDRIVE_FOLDER_NAME: must be a non-empty folder name without path separators or control characters"
                        .to_owned(),
                ));
            }
        }
        GoogleDriveRoot::SharedDrive {
            drive_id,
            root_folder_id,
        } => {
            if drive_id.trim().is_empty() || !drive_id.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(DesktopError::Config(
                    "invalid VEIL_GDRIVE_SHARED_DRIVE_ID: must be a non-empty ASCII identifier"
                        .to_owned(),
                ));
            }
            if let Some(folder_id) = root_folder_id
                && (folder_id.trim().is_empty() || !folder_id.bytes().all(|b| b.is_ascii_graphic()))
            {
                return Err(DesktopError::Config(
                    "invalid VEIL_GDRIVE_ROOT_FOLDER_ID: must be a non-empty ASCII identifier"
                        .to_owned(),
                ));
            }
        }
    }

    for (label, url) in [
        ("VEIL_GDRIVE_API_BASE_URL", config.api_base_url.as_str()),
        (
            "VEIL_GDRIVE_UPLOAD_BASE_URL",
            config.upload_base_url.as_str(),
        ),
    ] {
        validate_cloud_endpoint_url(
            label,
            url,
            config.allow_insecure_http,
            "VEIL_GDRIVE_ALLOW_INSECURE_HTTP",
        )?;
    }
    Ok(())
}

impl StorageBackendConfig {
    /// Returns the non-secret backend kind identifier
    /// (`nextcloud`, `nextcloud-local`, `s3`, `onedrive`, or `gdrive`).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Nextcloud(_) => "nextcloud",
            Self::NextcloudLocal { .. } => "nextcloud-local",
            Self::S3(_) => "s3",
            Self::OneDrive { .. } => "onedrive",
            Self::GoogleDrive { .. } => "gdrive",
        }
    }

    /// Parses [`StorageBackendConfig`] from a caller-provided string environment lookup
    /// closure, validating all required fields fail-closed without mutating process
    /// environment state.
    pub fn from_env_lookup<F>(
        lookup: F,
        fallback_sync_root: Option<PathBuf>,
    ) -> Result<Self, DesktopError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_env_os_lookup(|key| lookup(key).map(OsString::from), fallback_sync_root)
    }

    fn parse_nextcloud_webdav_from_env<F>(lookup: &F) -> Result<Self, DesktopError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let allow_insecure_http =
            parse_env_bool(lookup, "VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", false)?;
        let base_url = required_env_no_control(lookup, "VEIL_NEXTCLOUD_URL")?;
        validate_nextcloud_webdav_url(&base_url, allow_insecure_http)?;

        let username = required_env_no_control(lookup, "VEIL_NEXTCLOUD_USER")?;
        let app_password = optional_secret_env_no_control(lookup, "VEIL_NEXTCLOUD_APP_PASSWORD")?;
        let raw_bearer = optional_secret_env_no_control(lookup, "VEIL_NEXTCLOUD_BEARER_TOKEN")?;

        let auth = match (app_password, raw_bearer) {
            (Some(_), Some(_)) => {
                return Err(DesktopError::Config(
                    "cannot set both VEIL_NEXTCLOUD_APP_PASSWORD and VEIL_NEXTCLOUD_BEARER_TOKEN"
                        .to_owned(),
                ));
            }
            (None, None) => {
                return Err(DesktopError::Config(
                    "Nextcloud storage requires either VEIL_NEXTCLOUD_APP_PASSWORD or VEIL_NEXTCLOUD_BEARER_TOKEN"
                        .to_owned(),
                ));
            }
            (Some(password), None) => {
                NextcloudWebDavAuth::app_password(SecretString::new(password.as_str().to_owned()))
            }
            (None, Some(token)) => {
                let bearer = BearerToken::new(token.as_str().to_owned()).map_err(|_| {
                    DesktopError::Config(
                        "VEIL_NEXTCLOUD_BEARER_TOKEN is empty or contains invalid HTTP header characters"
                            .to_owned(),
                    )
                })?;
                NextcloudWebDavAuth::bearer_token(bearer)
            }
        };

        let mut cfg = NextcloudWebDavConfig::new(base_url, username, auth)
            .with_allow_insecure_http(allow_insecure_http);
        if let Some(root_path) = optional_env_no_control(lookup, "VEIL_NEXTCLOUD_ROOT_PATH")? {
            cfg = cfg.with_root_path(root_path);
        }
        if let Some(pem_bytes) =
            load_custom_ca_pem_from_env(lookup, "VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH")?
        {
            cfg = cfg.with_custom_ca_pem(pem_bytes);
        }
        Ok(Self::Nextcloud(Some(Box::new(cfg))))
    }

    /// Parses [`StorageBackendConfig`] from a caller-provided OS environment lookup closure,
    /// failing closed with [`DesktopError::Config`] if any inspected variable contains
    /// non-UTF-8 bytes or invalid configuration values.
    #[allow(clippy::too_many_lines)]
    pub fn from_env_os_lookup<F>(
        lookup: F,
        fallback_sync_root: Option<PathBuf>,
    ) -> Result<Self, DesktopError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let explicit_backend =
            optional_env_no_control(&lookup, ENV_STORAGE_BACKEND)?.map(|v| v.to_ascii_lowercase());

        let parsed = match explicit_backend.as_deref() {
            None => {
                let allow_insecure_http =
                    parse_env_bool(&lookup, "VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", false)?;
                let has_webdav_env = optional_env_no_control(&lookup, "VEIL_NEXTCLOUD_USER")?
                    .is_some()
                    || optional_secret_env_no_control(&lookup, "VEIL_NEXTCLOUD_APP_PASSWORD")?
                        .is_some()
                    || optional_secret_env_no_control(&lookup, "VEIL_NEXTCLOUD_BEARER_TOKEN")?
                        .is_some()
                    || optional_env_no_control(&lookup, "VEIL_NEXTCLOUD_ROOT_PATH")?.is_some()
                    || allow_insecure_http
                    || optional_env_no_control(&lookup, "VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH")?
                        .is_some();
                if has_webdav_env {
                    Self::parse_nextcloud_webdav_from_env(&lookup)?
                } else {
                    Self::Nextcloud(None)
                }
            }
            Some("nextcloud") => Self::parse_nextcloud_webdav_from_env(&lookup)?,
            Some("nextcloud-local" | "nextcloud_local") => Self::NextcloudLocal {
                sync_root: fallback_sync_root,
            },
            Some("s3") => {
                let endpoint = required_env_no_control(&lookup, "VEIL_S3_ENDPOINT")?;
                let bucket = required_env_no_control(&lookup, "VEIL_S3_BUCKET")?;
                let region = required_env_no_control(&lookup, "VEIL_S3_REGION")?;
                let access_key_id = required_env_no_control(&lookup, "VEIL_S3_ACCESS_KEY_ID")?;
                let secret_access_key =
                    required_env_no_control(&lookup, "VEIL_S3_SECRET_ACCESS_KEY")?;

                let mut creds = S3Credentials::new(access_key_id, secret_access_key);
                if let Some(session_token) =
                    optional_env_no_control(&lookup, "VEIL_S3_SESSION_TOKEN")?
                {
                    creds = creds.with_session_token(session_token);
                }

                let mut cfg = S3StorageConfig::new(endpoint, bucket, region, creds);
                if let Some(prefix) = optional_env_no_control(&lookup, "VEIL_S3_KEY_PREFIX")? {
                    cfg = cfg.with_key_prefix(prefix);
                }
                if parse_env_bool(&lookup, "VEIL_S3_FORCE_PATH_STYLE", false)? {
                    cfg = cfg.with_force_path_style(true);
                }
                if parse_env_bool(&lookup, "VEIL_S3_ALLOW_INSECURE_HTTP", false)? {
                    cfg = cfg.with_allow_insecure_http(true);
                }
                if let Some(pem_bytes) =
                    load_custom_ca_pem_from_env(&lookup, "VEIL_S3_CUSTOM_CA_PEM_PATH")?
                {
                    cfg = cfg.with_custom_ca_pem(pem_bytes);
                }
                Self::S3(cfg)
            }
            Some("onedrive") => {
                let raw_token = required_env_no_control(&lookup, "VEIL_ONEDRIVE_BEARER_TOKEN")?;
                let bearer_token = BearerToken::new(raw_token).map_err(|_| {
                    DesktopError::Config(
                        "VEIL_ONEDRIVE_BEARER_TOKEN is empty or contains invalid HTTP header characters"
                            .to_owned(),
                    )
                })?;
                let mut cfg = OneDriveConfig::new();
                if let Some(base_url) =
                    optional_env_no_control(&lookup, "VEIL_ONEDRIVE_GRAPH_BASE_URL")?
                {
                    cfg = cfg.with_graph_base_url(base_url);
                }
                if parse_env_bool(&lookup, "VEIL_ONEDRIVE_ALLOW_INSECURE_HTTP", false)? {
                    cfg = cfg.with_allow_insecure_http(true);
                }
                if let Some(root_path) =
                    optional_env_no_control(&lookup, "VEIL_ONEDRIVE_ROOT_PATH")?
                {
                    cfg = cfg.with_root_path(root_path);
                }
                if let Some(local_sync) =
                    optional_env_no_control(&lookup, "VEIL_ONEDRIVE_LOCAL_SYNC_ROOT")?
                {
                    cfg = cfg.with_local_sync_root(PathBuf::from(local_sync));
                }

                let explicit_drive_id = optional_env_no_control(&lookup, "VEIL_ONEDRIVE_DRIVE_ID")?;
                let explicit_site_id = optional_env_no_control(&lookup, "VEIL_ONEDRIVE_SITE_ID")?;
                if explicit_drive_id.is_some() && explicit_site_id.is_some() {
                    return Err(DesktopError::Config(
                        "cannot set both VEIL_ONEDRIVE_DRIVE_ID and VEIL_ONEDRIVE_SITE_ID"
                            .to_owned(),
                    ));
                }
                let drive_target = match optional_env_no_control(
                    &lookup,
                    "VEIL_ONEDRIVE_DRIVE_TARGET",
                )? {
                    Some(raw_target) => {
                        let lower = raw_target.to_ascii_lowercase();
                        if lower == "me" {
                            if explicit_drive_id.is_some() || explicit_site_id.is_some() {
                                return Err(DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=me conflicts with VEIL_ONEDRIVE_DRIVE_ID / VEIL_ONEDRIVE_SITE_ID"
                                        .to_owned(),
                                ));
                            }
                            OneDriveDriveTarget::Me
                        } else if lower == "approot" || lower == "app_root" {
                            if explicit_drive_id.is_some() || explicit_site_id.is_some() {
                                return Err(DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=app_root conflicts with VEIL_ONEDRIVE_DRIVE_ID / VEIL_ONEDRIVE_SITE_ID"
                                        .to_owned(),
                                ));
                            }
                            OneDriveDriveTarget::AppRoot
                        } else if lower == "drive_id" {
                            if explicit_site_id.is_some() {
                                return Err(DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=drive_id conflicts with VEIL_ONEDRIVE_SITE_ID"
                                        .to_owned(),
                                ));
                            }
                            let drive_id = explicit_drive_id.ok_or_else(|| {
                                DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=drive_id requires VEIL_ONEDRIVE_DRIVE_ID"
                                        .to_owned(),
                                )
                            })?;
                            OneDriveDriveTarget::DriveId(drive_id)
                        } else if lower == "site_drive" {
                            if explicit_drive_id.is_some() {
                                return Err(DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=site_drive conflicts with VEIL_ONEDRIVE_DRIVE_ID"
                                        .to_owned(),
                                ));
                            }
                            let site_id = explicit_site_id.ok_or_else(|| {
                                DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=site_drive requires VEIL_ONEDRIVE_SITE_ID"
                                        .to_owned(),
                                )
                            })?;
                            OneDriveDriveTarget::SiteDrive { site_id }
                        } else if let Some(id) = raw_target.strip_prefix("drive:") {
                            if explicit_site_id.is_some() || explicit_drive_id.is_some() {
                                return Err(DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=drive:<id> conflicts with VEIL_ONEDRIVE_DRIVE_ID / VEIL_ONEDRIVE_SITE_ID"
                                        .to_owned(),
                                ));
                            }
                            OneDriveDriveTarget::DriveId(id.trim().to_owned())
                        } else if let Some(id) = raw_target.strip_prefix("site:") {
                            if explicit_drive_id.is_some() || explicit_site_id.is_some() {
                                return Err(DesktopError::Config(
                                    "VEIL_ONEDRIVE_DRIVE_TARGET=site:<id> conflicts with VEIL_ONEDRIVE_DRIVE_ID / VEIL_ONEDRIVE_SITE_ID"
                                        .to_owned(),
                                ));
                            }
                            OneDriveDriveTarget::SiteDrive {
                                site_id: id.trim().to_owned(),
                            }
                        } else {
                            return Err(DesktopError::Config(format!(
                                "invalid VEIL_ONEDRIVE_DRIVE_TARGET `{raw_target}`; expected `me`, `approot`, `app_root`, `drive_id`, `site_drive`, `drive:<id>`, or `site:<id>`"
                            )));
                        }
                    }
                    None => {
                        if let Some(drive_id) = explicit_drive_id {
                            OneDriveDriveTarget::DriveId(drive_id)
                        } else if let Some(site_id) = explicit_site_id {
                            OneDriveDriveTarget::SiteDrive { site_id }
                        } else {
                            OneDriveDriveTarget::Me
                        }
                    }
                };
                cfg = cfg.with_drive_target(drive_target);
                Self::OneDrive {
                    config: cfg,
                    bearer_token,
                }
            }
            Some("gdrive" | "google_drive") => {
                let raw_token = optional_secret_env_no_control(&lookup, "VEIL_GDRIVE_BEARER_TOKEN")?
                    .ok_or_else(|| {
                        DesktopError::Config(
                            "missing required environment variable `VEIL_GDRIVE_BEARER_TOKEN` for configured storage backend"
                                .to_owned(),
                        )
                    })?;
                let bearer_token = BearerToken::new(raw_token.trim()).map_err(|_| {
                    DesktopError::Config(
                        "VEIL_GDRIVE_BEARER_TOKEN is empty or contains invalid HTTP header characters"
                            .to_owned(),
                    )
                })?;

                let root_mode = optional_env_no_control(&lookup, "VEIL_GDRIVE_ROOT_MODE")?
                    .map_or_else(|| "drive_folder".to_owned(), |v| v.to_ascii_lowercase());
                let explicit_shared_drive_id =
                    optional_env_no_control(&lookup, "VEIL_GDRIVE_SHARED_DRIVE_ID")?;
                let explicit_folder_name =
                    optional_env_no_control(&lookup, "VEIL_GDRIVE_FOLDER_NAME")?;
                let explicit_root_folder_id =
                    optional_env_no_control(&lookup, "VEIL_GDRIVE_ROOT_FOLDER_ID")?;
                let explicit_folder_id = optional_env_no_control(&lookup, "VEIL_GDRIVE_FOLDER_ID")?;

                let mut cfg = match root_mode.as_str() {
                    "app_data_folder" => {
                        if explicit_shared_drive_id.is_some()
                            || explicit_folder_name.is_some()
                            || explicit_root_folder_id.is_some()
                            || explicit_folder_id.is_some()
                        {
                            return Err(DesktopError::Config(
                                "VEIL_GDRIVE_ROOT_MODE=app_data_folder conflicts with VEIL_GDRIVE_SHARED_DRIVE_ID, VEIL_GDRIVE_FOLDER_NAME, VEIL_GDRIVE_ROOT_FOLDER_ID, or VEIL_GDRIVE_FOLDER_ID"
                                    .to_owned(),
                            ));
                        }
                        GoogleDriveConfig::app_data_folder()
                    }
                    "drive_folder" => {
                        if explicit_shared_drive_id.is_some()
                            || explicit_root_folder_id.is_some()
                            || explicit_folder_id.is_some()
                        {
                            return Err(DesktopError::Config(
                                "VEIL_GDRIVE_ROOT_MODE=drive_folder conflicts with VEIL_GDRIVE_SHARED_DRIVE_ID, VEIL_GDRIVE_ROOT_FOLDER_ID, or VEIL_GDRIVE_FOLDER_ID"
                                    .to_owned(),
                            ));
                        }
                        let folder_name = explicit_folder_name
                            .unwrap_or_else(|| GOOGLE_DRIVE_VEIL_ROOT_FOLDER.to_owned());
                        GoogleDriveConfig::drive_folder(folder_name)
                    }
                    "shared_drive" => {
                        if explicit_folder_name.is_some() || explicit_folder_id.is_some() {
                            return Err(DesktopError::Config(
                                "VEIL_GDRIVE_ROOT_MODE=shared_drive conflicts with VEIL_GDRIVE_FOLDER_NAME or VEIL_GDRIVE_FOLDER_ID"
                                    .to_owned(),
                            ));
                        }
                        let drive_id = explicit_shared_drive_id.ok_or_else(|| {
                            DesktopError::Config(
                                "missing required environment variable `VEIL_GDRIVE_SHARED_DRIVE_ID` for configured storage backend"
                                    .to_owned(),
                            )
                        })?;
                        if let Some(root_folder_id) = explicit_root_folder_id {
                            GoogleDriveConfig::shared_drive_folder(drive_id, root_folder_id)
                        } else {
                            GoogleDriveConfig::shared_drive(drive_id)
                        }
                    }
                    "shared_drive_folder" => {
                        if explicit_folder_name.is_some() {
                            return Err(DesktopError::Config(
                                "VEIL_GDRIVE_ROOT_MODE=shared_drive_folder conflicts with VEIL_GDRIVE_FOLDER_NAME"
                                    .to_owned(),
                            ));
                        }
                        if explicit_root_folder_id.is_some() && explicit_folder_id.is_some() {
                            return Err(DesktopError::Config(
                                "cannot set both VEIL_GDRIVE_ROOT_FOLDER_ID and VEIL_GDRIVE_FOLDER_ID"
                                    .to_owned(),
                            ));
                        }
                        let drive_id = explicit_shared_drive_id.ok_or_else(|| {
                            DesktopError::Config(
                                "missing required environment variable `VEIL_GDRIVE_SHARED_DRIVE_ID` for configured storage backend"
                                    .to_owned(),
                            )
                        })?;
                        let folder_id = explicit_root_folder_id
                            .or(explicit_folder_id)
                            .ok_or_else(|| {
                                DesktopError::Config(
                                    "VEIL_GDRIVE_ROOT_MODE=shared_drive_folder requires VEIL_GDRIVE_ROOT_FOLDER_ID or VEIL_GDRIVE_FOLDER_ID"
                                        .to_owned(),
                                )
                            })?;
                        GoogleDriveConfig::shared_drive_folder(drive_id, folder_id)
                    }
                    other => {
                        return Err(DesktopError::Config(format!(
                            "invalid VEIL_GDRIVE_ROOT_MODE `{other}`; expected `drive_folder`, `app_data_folder`, `shared_drive`, or `shared_drive_folder`"
                        )));
                    }
                };

                if let Some(api_url) = optional_env_no_control(&lookup, "VEIL_GDRIVE_API_BASE_URL")?
                {
                    cfg = cfg.with_api_base_url(api_url);
                }
                if let Some(upload_url) =
                    optional_env_no_control(&lookup, "VEIL_GDRIVE_UPLOAD_BASE_URL")?
                {
                    cfg = cfg.with_upload_base_url(upload_url);
                }
                if parse_env_bool(&lookup, "VEIL_GDRIVE_ALLOW_INSECURE_HTTP", false)? {
                    cfg = cfg.with_allow_insecure_http(true);
                }
                Self::GoogleDrive {
                    config: cfg,
                    bearer_token,
                }
            }
            Some(other) => {
                return Err(DesktopError::Config(format!(
                    "unsupported {ENV_STORAGE_BACKEND} value `{other}`; expected one of: nextcloud, nextcloud-local, s3, onedrive, gdrive"
                )));
            }
        };

        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates this storage backend configuration fail-closed without leaking secrets.
    pub fn validate(&self) -> Result<(), DesktopError> {
        match self {
            Self::Nextcloud(None) | Self::NextcloudLocal { .. } => Ok(()),
            Self::Nextcloud(Some(cfg)) => {
                validate_nextcloud_webdav_url(&cfg.base_url, cfg.allow_insecure_http)?;
                if cfg.username.is_empty() || contains_ascii_control(&cfg.username) {
                    return Err(DesktopError::Config(
                        "invalid VEIL_NEXTCLOUD_USER: must be non-empty and free of ASCII control characters"
                            .to_owned(),
                    ));
                }
                if contains_ascii_control(&cfg.root_path) {
                    return Err(DesktopError::Config(
                        "invalid VEIL_NEXTCLOUD_ROOT_PATH: ASCII control characters are not permitted"
                            .to_owned(),
                    ));
                }
                cfg.validate().map_err(|err| {
                    DesktopError::Config(format!("invalid Nextcloud storage configuration: {err}"))
                })
            }
            Self::S3(cfg) => {
                validate_cloud_endpoint_url(
                    "VEIL_S3_ENDPOINT",
                    &cfg.endpoint,
                    cfg.allow_insecure_http,
                    "VEIL_S3_ALLOW_INSECURE_HTTP",
                )?;
                validate_no_control_or_whitespace_secret(
                    "VEIL_S3_ACCESS_KEY_ID",
                    cfg.credentials.access_key_id(),
                )?;
                validate_no_control_or_whitespace_secret(
                    "VEIL_S3_SECRET_ACCESS_KEY",
                    cfg.credentials.secret_access_key().expose_secret(),
                )?;
                if let Some(tok) = cfg.credentials.session_token() {
                    validate_no_control_or_whitespace_secret(
                        "VEIL_S3_SESSION_TOKEN",
                        tok.expose_secret(),
                    )?;
                }
                if contains_ascii_control(&cfg.bucket) {
                    return Err(DesktopError::Config(
                        "invalid VEIL_S3_BUCKET: ASCII control characters are not permitted"
                            .to_owned(),
                    ));
                }
                if contains_ascii_control(&cfg.region) {
                    return Err(DesktopError::Config(
                        "invalid VEIL_S3_REGION: ASCII control characters are not permitted"
                            .to_owned(),
                    ));
                }
                if cfg
                    .key_prefix
                    .as_deref()
                    .is_some_and(contains_ascii_control)
                {
                    return Err(DesktopError::Config(
                        "invalid VEIL_S3_KEY_PREFIX: ASCII control characters are not permitted"
                            .to_owned(),
                    ));
                }
                cfg.validate().map_err(|err| {
                    DesktopError::Config(format!("invalid S3 storage configuration: {err}"))
                })
            }
            Self::OneDrive { config, .. } => {
                validate_cloud_endpoint_url(
                    "VEIL_ONEDRIVE_GRAPH_BASE_URL",
                    &config.graph_base_url,
                    config.allow_insecure_http,
                    "VEIL_ONEDRIVE_ALLOW_INSECURE_HTTP",
                )?;
                config.validate().map(|_| ()).map_err(|err| {
                    DesktopError::Config(format!("invalid OneDrive storage configuration: {err}"))
                })
            }
            Self::GoogleDrive { config, .. } => validate_google_drive_config(config),
        }
    }

    /// Constructs a live [`StorageBackend`] driver from this configuration.
    pub fn build_storage_backend(
        &self,
        fallback_sync_root: Option<&Path>,
    ) -> Result<Arc<dyn StorageBackend>, DesktopError> {
        Ok(self.build_configured_backend(fallback_sync_root)?.as_dyn())
    }

    pub(crate) fn build_configured_backend(
        &self,
        fallback_sync_root: Option<&Path>,
    ) -> Result<ConfiguredStorageBackend, DesktopError> {
        self.validate()?;
        match self {
            Self::Nextcloud(None) => {
                tracing::warn!(
                    "Nextcloud storage is not configured; set VEIL_NEXTCLOUD_URL, VEIL_NEXTCLOUD_USER, \
                     and VEIL_NEXTCLOUD_APP_PASSWORD (or VEIL_NEXTCLOUD_BEARER_TOKEN), or set \
                     VEIL_STORAGE_BACKEND=nextcloud-local with VEIL_SYNC_ROOT"
                );
                Err(DesktopError::Config(
                    "Cloud storage is not configured yet. Connect Nextcloud or your cloud storage provider before opening encrypted workspaces."
                        .to_owned(),
                ))
            }
            Self::Nextcloud(Some(cfg)) => {
                let backend = Arc::new(NextcloudWebDavBackend::new((**cfg).clone())?);
                Ok(ConfiguredStorageBackend::NextcloudWebDav(backend))
            }
            Self::NextcloudLocal { sync_root } => {
                let effective_root = sync_root
                    .as_deref()
                    .or(fallback_sync_root)
                    .map(Path::to_path_buf)
                    .ok_or_else(|| {
                        tracing::warn!(
                            "Nextcloud local sync folder is not configured; set VEIL_SYNC_ROOT or VEIL_NEXTCLOUD_SYNC_DIR"
                        );
                        DesktopError::Config(
                            "Local Nextcloud folder is not configured yet. Select a synced folder before opening encrypted workspaces."
                                .to_owned(),
                        )
                    })?;
                let cfg = NextcloudSyncConfig::from_nextcloud_root(effective_root);
                let backend = Arc::new(NextcloudSyncBackend::new(cfg)?);
                Ok(ConfiguredStorageBackend::NextcloudLocal(backend))
            }
            Self::S3(cfg) => {
                let backend = Arc::new(S3StorageBackend::new(cfg.clone())?);
                Ok(ConfiguredStorageBackend::Generic(
                    backend as Arc<dyn StorageBackend>,
                ))
            }
            Self::OneDrive {
                config,
                bearer_token,
            } => {
                let provider = Arc::new(StaticBearerTokenProvider::new(bearer_token.clone()));
                let backend = Arc::new(OneDriveStorageBackend::new(config.clone(), provider)?);
                Ok(ConfiguredStorageBackend::Generic(
                    backend as Arc<dyn StorageBackend>,
                ))
            }
            Self::GoogleDrive {
                config,
                bearer_token,
            } => {
                let provider = Arc::new(ZeroizingGoogleDriveTokenProvider {
                    token: bearer_token.clone(),
                });
                let backend = Arc::new(GoogleDriveStorageBackend::new(config.clone(), provider)?);
                Ok(ConfiguredStorageBackend::Generic(
                    backend as Arc<dyn StorageBackend>,
                ))
            }
        }
    }
}

fn parse_keystore_memory_lock_policy<F: Fn(&str) -> Option<OsString>>(
    lookup: &F,
) -> Result<MemoryLockPolicy, DesktopError> {
    let Some(raw) = optional_env_no_control(lookup, ENV_KEYSTORE_MEMORY_LOCK_POLICY)? else {
        return Ok(MemoryLockPolicy::Required);
    };
    match raw.to_ascii_lowercase().as_str() {
        "required" | "strict" | "strict_fail_closed" => Ok(MemoryLockPolicy::Required),
        "best_effort" | "best-effort" => Ok(MemoryLockPolicy::BestEffort),
        other => Err(DesktopError::Config(format!(
            "invalid {ENV_KEYSTORE_MEMORY_LOCK_POLICY} value `{other}`; expected `required` or `best_effort`"
        ))),
    }
}

const fn keystore_memory_lock_policy_label(policy: MemoryLockPolicy) -> &'static str {
    match policy {
        MemoryLockPolicy::Required => "required",
        MemoryLockPolicy::BestEffort => "best_effort",
        MemoryLockPolicy::NoLock => "no_lock",
    }
}

fn map_keystore_unlock_error(err: veil_cli::CliError, policy: MemoryLockPolicy) -> DesktopError {
    match err {
        veil_cli::CliError::Crypto(CryptoError::MemoryLockFailed(detail)) => {
            DesktopError::Crypto(CryptoError::MemoryLockFailed(format!(
                "strict keystore memory pinning ({}) was denied by the OS ({detail}); increase RLIMIT_MEMLOCK / process working-set quota or set {ENV_KEYSTORE_MEMORY_LOCK_POLICY}=best_effort to allow unpinned fallback",
                keystore_memory_lock_policy_label(policy)
            )))
        }
        other => other.into(),
    }
}

/// Zeroizing holder for session tokens extracted during logout or stale-login teardown.
struct RevokeSessionTokens {
    access_token: SecretText,
    refresh_token: SecretText,
    access_expires_at: DateTime<Utc>,
}

enum CommitRefreshOutcome {
    Committed,
    Rejected(DesktopError),
    LoggedOutOrphan(RevokeSessionTokens),
}

impl fmt::Debug for RevokeSessionTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeSessionTokens")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("access_expires_at", &self.access_expires_at)
            .finish()
    }
}

impl Zeroize for RevokeSessionTokens {
    fn zeroize(&mut self) {
        self.access_token.purge();
        self.refresh_token.purge();
    }
}

impl Drop for RevokeSessionTokens {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RevokeSessionTokens {}

impl Purgeable for RevokeSessionTokens {
    fn purge(&mut self) {
        self.zeroize();
    }

    fn is_purged(&self) -> bool {
        self.access_token.is_purged() && self.refresh_token.is_purged()
    }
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
    /// Selected blind storage backend (`nextcloud`, `nextcloud-local`, `s3`, `onedrive`, or `gdrive`).
    pub storage_backend: StorageBackendConfig,
    /// Sandbox enforcement policy (`platform_adaptive` or `strict_fail_closed`).
    pub sandbox_enforcement: SandboxEnforcementMode,
    /// OS memory-pinning policy enforced for local device keystore unlocks (`Required` by default).
    pub keystore_memory_lock_policy: MemoryLockPolicy,
    /// Optional explicit 64-hex SHA-256 fingerprint pin for the server's Ed25519 capability key.
    pub pinned_capability_key_fingerprint: Option<String>,
    /// Argon2id parameters used for keystore operations.
    pub kdf_params: KdfParams,
    /// When `true`, reject any resource read lacking a signed `BlobFreshnessCommitment`
    /// (even when no local pin exists yet). Parsed from `VEIL_REQUIRE_BLOB_COMMITMENTS`
    /// (default `false`).
    pub require_blob_commitments: bool,
}

impl DesktopRuntimeConfig {
    /// Resolves desktop configuration from standard `VEIL_*` environment variables,
    /// failing closed on non-UTF-8 or invalid values and falling back to isolated
    /// loopback development defaults when unset.
    pub fn from_env() -> Result<Self, DesktopError> {
        let config_dir = SessionStore::default_config_dir()?;
        Self::from_env_os_lookup(|key| std::env::var_os(key), config_dir)
    }

    /// Resolves desktop configuration from a caller-provided string environment lookup
    /// closure, enabling deterministic unit testing of all 4 storage backends without
    /// mutating global process environment variables.
    pub fn from_env_lookup<F>(lookup: F, default_config_dir: PathBuf) -> Result<Self, DesktopError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_env_os_lookup(|key| lookup(key).map(OsString::from), default_config_dir)
    }

    /// Resolves desktop configuration from a caller-provided OS environment lookup closure,
    /// failing closed with [`DesktopError::Config`] if any inspected `VEIL_*` variable
    /// contains non-UTF-8 bytes or invalid configuration values.
    pub fn from_env_os_lookup<F>(
        lookup: F,
        default_config_dir: PathBuf,
    ) -> Result<Self, DesktopError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let defaults = ClientEnvironmentConfig::default();
        let server_url =
            optional_env_no_control(&lookup, "VEIL_SERVER_URL")?.unwrap_or(defaults.server_url);
        let nextcloud_url = optional_env_no_control(&lookup, "VEIL_NEXTCLOUD_URL")?
            .unwrap_or(defaults.nextcloud_url);
        validate_service_url("VEIL_SERVER_URL", &server_url)?;
        validate_service_url("VEIL_NEXTCLOUD_URL", &nextcloud_url)?;
        let sync_root = match optional_env_no_control(&lookup, "VEIL_SYNC_ROOT")? {
            Some(path) => Some(PathBuf::from(path)),
            None => optional_env_no_control(&lookup, "VEIL_NEXTCLOUD_SYNC_DIR")?.map(PathBuf::from),
        };
        let pinned_capability_key_fingerprint =
            optional_env_no_control(&lookup, "VEIL_SERVER_CAPABILITY_KEY_FINGERPRINT")?;
        let storage_backend = StorageBackendConfig::from_env_os_lookup(&lookup, sync_root.clone())?;
        let sandbox_cfg = SandboxSecurityConfig::from_env_os_lookup(&lookup)?;
        let keystore_memory_lock_policy = parse_keystore_memory_lock_policy(&lookup)?;
        let require_blob_commitments =
            parse_env_bool(&lookup, ENV_REQUIRE_BLOB_COMMITMENTS, false)?;

        Ok(Self {
            server_url,
            nextcloud_url,
            config_dir: default_config_dir,
            sync_root,
            storage_backend,
            sandbox_enforcement: sandbox_cfg.enforcement,
            keystore_memory_lock_policy,
            pinned_capability_key_fingerprint,
            kdf_params: KdfParams::owasp_recommended(),
            require_blob_commitments,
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

/// RAII cancel-safety guard armed immediately after [`DesktopAppState::commit_opened_document_session`]
/// succeeds inside `open_document_session_with_mode_and_expected_session`.
///
/// If the async future is dropped/cancelled mid-`acquire_document_edit_lease().await` (before
/// returning `Ok(summary)` to callers), [`Drop`] synchronously closes and zeroizes the freshly
/// committed [`ActiveDocumentSession`] and spawns a bounded best-effort `DELETE .../edit-lease`
/// if an acquisition request was in flight or had already succeeded.
struct CommittedDocumentSessionGuard<'a> {
    state: &'a DesktopAppState,
    document_session_id: Uuid,
    expected_session_id: Uuid,
    workspace_id: WorkspaceId,
    resource_id: ResourceId,
    lease_in_flight: bool,
    armed: bool,
}

impl<'a> CommittedDocumentSessionGuard<'a> {
    fn new(
        state: &'a DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Uuid,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) -> Self {
        Self {
            state,
            document_session_id,
            expected_session_id,
            workspace_id,
            resource_id,
            lease_in_flight: false,
            armed: true,
        }
    }

    fn set_lease_in_flight(&mut self, in_flight: bool) {
        self.lease_in_flight = in_flight;
    }

    fn disarm(&mut self) {
        self.armed = false;
        self.lease_in_flight = false;
    }
}

impl Drop for CommittedDocumentSessionGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let _ = self.state.close_document_session(self.document_session_id);
            if self.lease_in_flight {
                self.lease_in_flight = false;
                self.state.spawn_best_effort_release_if_unheld(
                    self.expected_session_id,
                    self.workspace_id.clone(),
                    self.resource_id.clone(),
                );
            }
        }
    }
}

/// Rust-side active document session holding swap-pinned decrypted plaintext and
/// metadata strictly inside a dedicated [`PurgeRegistry`].
struct ActiveDocumentSession {
    summary: OpenDocumentSessionDto,
    blob_version: VersionToken,
    is_workspace_wrapped: bool,
    wrapped_wk_version: Option<u32>,
    last_persisted_draft_sha256: Option<[u8; 32]>,
    last_persisted_editor_revision: Option<u64>,
    draft_save_lock: Arc<tokio::sync::Mutex<()>>,
    save_commit_epoch: Arc<std::sync::atomic::AtomicU64>,
    doc_registry: PurgeRegistry,
    _metadata_handle: SharedSecretHandle<DocumentMetadata>,
    _plaintext_handle: SharedSecretHandle<ZeroizingPlaintext>,
}

/// Active authenticated `(user_id, device_id)` identity resolved for local draft operations,
/// optionally carrying a cloned RAM-only unlocked device keypair handle when the vault is live.
pub(crate) struct ActiveDraftIdentity {
    pub(crate) active_session_id: Uuid,
    pub(crate) user_id: UserId,
    pub(crate) device_id: DeviceId,
    pub(crate) unlocked_vault: Option<SharedSecretHandle<UnlockedDeviceKeypair>>,
}

/// Verified non-expired editable document session context for local encrypted draft capture
/// (enforcing display protection, sandbox posture, RAM-unlocked vault, and `Editable` mode
/// WITHOUT requiring fresh TOTP step-up).
pub(crate) struct EditableDraftSessionContext {
    pub(crate) active_session_id: Uuid,
    pub(crate) user_id: UserId,
    pub(crate) device_id: DeviceId,
    pub(crate) vault_handle: SharedSecretHandle<UnlockedDeviceKeypair>,
    pub(crate) summary: OpenDocumentSessionDto,
    pub(crate) last_persisted_draft_sha256: Option<[u8; 32]>,
    pub(crate) last_persisted_editor_revision: Option<u64>,
    pub(crate) save_commit_epoch: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) initial_save_commit_epoch: u64,
    pub(crate) initial_switch_epoch: u64,
    pub(crate) initial_display_purge_epoch: u64,
}

/// Scoped non-leaking snapshot of an active editable document prepared for atomic save/rotation.
pub(crate) struct EditableSaveSnapshot {
    pub(crate) session_handle: SharedSecretHandle<LocalSession>,
    pub(crate) expected_session_id: Uuid,
    pub(crate) summary: OpenDocumentSessionDto,
    pub(crate) expected_blob_version: VersionToken,
    pub(crate) is_workspace_wrapped: bool,
    pub(crate) wrapped_wk_version: Option<u32>,
    pub(crate) metadata_handle: SharedSecretHandle<DocumentMetadata>,
    pub(crate) initial_switch_epoch: u64,
}

/// Updated capability-claim metadata propagated alongside an atomic overwrite commit (`M-3`).
pub(crate) struct SavedDocumentClaimUpdate {
    pub(crate) claim_id: Uuid,
    pub(crate) server_key_id: String,
    pub(crate) watermark_required: bool,
    pub(crate) watermark_label: Option<String>,
}

/// Updated metadata and swap-pinned plaintext committed back into [`ActiveDocumentSession`]
/// after an atomic storage save or key rotation completes.
pub(crate) struct SavedDocumentCommit {
    pub(crate) opaque_blob_id: String,
    pub(crate) blob_version: VersionToken,
    pub(crate) key_version: u32,
    pub(crate) cipher_suite: String,
    pub(crate) is_workspace_wrapped: bool,
    pub(crate) wrapped_wk_version: Option<u32>,
    pub(crate) metadata: DocumentMetadata,
    pub(crate) plaintext: ZeroizingPlaintext,
    pub(crate) plaintext_bytes: u64,
    pub(crate) plaintext_sha256: String,
    pub(crate) claim_expires_at: DateTime<Utc>,
    pub(crate) claim_update: Option<SavedDocumentClaimUpdate>,
}

/// Updated metadata, capability claim, and swap-pinned plaintext committed back into
/// [`ActiveDocumentSession`] after an in-place live document reload (`reload_document_session`).
pub(crate) struct ReloadedDocumentCommit {
    pub(crate) opaque_blob_id: String,
    pub(crate) blob_version: VersionToken,
    pub(crate) key_version: u32,
    pub(crate) cipher_suite: String,
    pub(crate) claim_id: Uuid,
    pub(crate) server_key_id: String,
    pub(crate) access_mode: CapabilityAccessMode,
    pub(crate) watermark_required: bool,
    pub(crate) watermark_label: Option<String>,
    pub(crate) is_workspace_wrapped: bool,
    pub(crate) wrapped_wk_version: Option<u32>,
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
        if let Some(ref mut digest) = self.last_persisted_draft_sha256 {
            digest.zeroize();
        }
        self.last_persisted_draft_sha256 = None;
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

/// Borrowed (session-cached) or ephemeral (per-call passphrase) unlocked device keypair.
///
/// Calling [`Self::release_if_ephemeral`] immediately zeroizes ephemeral keypairs while
/// leaving session-cached vault handles intact until session lock, logout, expiry, or exit.
pub(crate) struct ResolvedDeviceKeypair {
    handle: SharedSecretHandle<UnlockedDeviceKeypair>,
    ephemeral: bool,
}

impl ResolvedDeviceKeypair {
    #[must_use]
    pub(crate) fn handle(&self) -> &SharedSecretHandle<UnlockedDeviceKeypair> {
        &self.handle
    }

    pub(crate) fn release_if_ephemeral(&self) {
        if self.ephemeral {
            self.handle.purge_now();
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_test_handle(
        handle: SharedSecretHandle<UnlockedDeviceKeypair>,
        ephemeral: bool,
    ) -> Self {
        Self { handle, ephemeral }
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
        refresh_expires_at: DateTime<Utc>,
        refresh_epoch: u64,
        step_up_expires_at: Option<DateTime<Utc>>,
        active_device_id: Option<String>,
        unlocked_vault: Option<(DeviceId, SharedSecretHandle<UnlockedDeviceKeypair>)>,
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
            Self::PendingTotp { handle, .. } => {
                handle.purge_now();
            }
            Self::Authenticated {
                handle,
                unlocked_vault,
                ..
            } => {
                handle.purge_now();
                if let Some((_, vault_handle)) = unlocked_vault {
                    vault_handle.purge_now();
                }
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
                unlocked_vault,
                ..
            } => f
                .debug_struct("SessionSlot::Authenticated")
                .field("user_id", user_id)
                .field("session_id", session_id)
                .field("totp_verified", totp_verified)
                .field(
                    "vault_unlocked",
                    &unlocked_vault.as_ref().is_some_and(|(_, h)| !h.is_purged()),
                )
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

/// Callback invoked when an open active document session's virtual path and filename are
/// synchronized after a workspace rename or move (`(document_session_id, virtual_path, original_filename)`).
type DocumentPathSyncHook = Arc<dyn Fn(Uuid, &str, &str) -> bool + Send + Sync>;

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
    draft_store: Arc<EncryptedDraftStore>,
    clock: CliClock,
    csp_enforced: bool,
    session_registry: PurgeRegistry,
    _termination_guard: TerminationPurgeGuard,
    session: Arc<Mutex<SessionSlot>>,
    refresh_lock: tokio::sync::Mutex<()>,
    active_documents: Arc<Mutex<ActiveDocumentsState>>,
    custom_storage_backend: Mutex<Option<Arc<dyn StorageBackend>>>,
    configured_storage_backend: Mutex<Option<ConfiguredStorageBackend>>,
    display_protection: Mutex<Option<Arc<DisplayProtectionManager>>>,
    sandbox_posture: Mutex<Arc<SandboxPostureManager>>,
    watermark_state: Mutex<Arc<WatermarkState>>,
    document_close_hooks: Mutex<Vec<DocumentCloseHook>>,
    document_path_sync_hooks: Mutex<Vec<DocumentPathSyncHook>>,
    document_loss_hooks: Mutex<Vec<DocumentLossHook>>,
    window_close_approved: std::sync::atomic::AtomicBool,
    login_generation: std::sync::atomic::AtomicU64,
    /// Monotonic counter incremented inside [`Self::logout`] strictly BEFORE
    /// `draft_store.delete_all_for_user` so in-flight background draft saves inside
    /// `spawn_blocking` detect mid-write logout under `draft_store.io_lock` (`H-1`).
    logout_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Serializes synchronous Phase-1 prior-session teardown + Phase-2 commit across
    /// concurrent `commit_login_session_slot` calls so a stale login's Phase-1
    /// `session_registry.on_file_close()` can never race with or wipe a newer login's
    /// committed handle. Canonical lock order: `login_commit_lock` -> `session` ->
    /// `active_documents`. Never acquired by `lock_session`/`logout`/exit/purge hooks
    /// and NEVER held across `.await`.
    login_commit_lock: Mutex<()>,
    /// Leaf-mutex manager driving quiet ~45s advisory edit-lease renewal heartbeats and
    /// deterministic cancellation/release across all document-close and session-purge paths.
    edit_leases: Arc<crate::edit_lease::EditLeaseManager>,
    require_blob_commitments: std::sync::atomic::AtomicBool,
}

impl fmt::Debug for DesktopAppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let session_dbg = format!("{:?}", *lock_unpoisoned(&self.session));
        let doc_count = lock_unpoisoned(&self.active_documents).docs.len();
        f.debug_struct("DesktopAppState")
            .field("server_url", &self.config.server_url)
            .field("storage_backend", &self.config.storage_backend.kind())
            .field(
                "keystore_memory_lock_policy",
                &keystore_memory_lock_policy_label(self.config.keystore_memory_lock_policy),
            )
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
        validate_service_url("VEIL_SERVER_URL", &config.server_url)?;
        validate_service_url("VEIL_NEXTCLOUD_URL", &config.nextcloud_url)?;
        if config.keystore_memory_lock_policy == MemoryLockPolicy::NoLock {
            return Err(DesktopError::Config(format!(
                "invalid {ENV_KEYSTORE_MEMORY_LOCK_POLICY}: MemoryLockPolicy::NoLock is forbidden for device keystores; use `required` or `best_effort`"
            )));
        }
        config.storage_backend.validate()?;
        let api = VeilApiClient::new(&config.server_url)?.with_clock(Arc::clone(&clock));
        let store = SessionStore::new(config.config_dir.clone());
        let draft_store = Arc::new(EncryptedDraftStore::with_config_and_clock(
            DraftStoreConfig::new(config.config_dir.clone()),
            Arc::clone(&clock),
        )?);
        let session_registry = PurgeRegistry::new();
        let termination_guard = session_registry.termination_guard();
        let watermark_state = Arc::new(WatermarkState::new());
        let _watermark_purge_hook = watermark_state.register_purge_hook(&session_registry);
        let sandbox_posture = Arc::new(SandboxPostureManager::new(SandboxSecurityConfig {
            enforcement: config.sandbox_enforcement,
        }));
        let edit_leases = Arc::new(crate::edit_lease::EditLeaseManager::new(
            crate::edit_lease::DEFAULT_EDIT_LEASE_HEARTBEAT_INTERVAL,
        ));
        let weak_edit_leases = Arc::downgrade(&edit_leases);
        session_registry.register_hook(move |_reason| {
            if let Some(mgr) = weak_edit_leases.upgrade() {
                mgr.cancel_all_and_abort_pending_releases();
            }
        });
        let require_blob_commitments =
            std::sync::atomic::AtomicBool::new(config.require_blob_commitments);

        Ok(Self {
            config,
            api,
            store,
            draft_store,
            clock,
            csp_enforced: true,
            session_registry,
            _termination_guard: termination_guard,
            session: Arc::new(Mutex::new(SessionSlot::Unauthenticated)),
            refresh_lock: tokio::sync::Mutex::new(()),
            active_documents: Arc::new(Mutex::new(ActiveDocumentsState::default())),
            custom_storage_backend: Mutex::new(None),
            configured_storage_backend: Mutex::new(None),
            display_protection: Mutex::new(None),
            sandbox_posture: Mutex::new(sandbox_posture),
            watermark_state: Mutex::new(watermark_state),
            document_close_hooks: Mutex::new(Vec::new()),
            document_path_sync_hooks: Mutex::new(Vec::new()),
            document_loss_hooks: Mutex::new(Vec::new()),
            window_close_approved: std::sync::atomic::AtomicBool::new(false),
            login_generation: std::sync::atomic::AtomicU64::new(0),
            logout_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            login_commit_lock: Mutex::new(()),
            edit_leases,
            require_blob_commitments,
        })
    }

    /// Configures the quiet background edit-lease renewal heartbeat interval
    /// (clamped to `[MIN_EDIT_LEASE_HEARTBEAT_INTERVAL, MAX_EDIT_LEASE_HEARTBEAT_INTERVAL]`).
    #[must_use]
    pub fn with_edit_lease_heartbeat_interval(mut self, interval: std::time::Duration) -> Self {
        let edit_leases = Arc::new(crate::edit_lease::EditLeaseManager::new(interval));
        let weak_edit_leases = Arc::downgrade(&edit_leases);
        self.session_registry.register_hook(move |_reason| {
            if let Some(mgr) = weak_edit_leases.upgrade() {
                mgr.cancel_all_and_abort_pending_releases();
            }
        });
        self.edit_leases = edit_leases;
        self
    }

    /// Returns the number of active background edit-lease renewal heartbeats currently tracked.
    #[must_use]
    pub fn active_edit_lease_heartbeat_count(&self) -> usize {
        self.edit_leases.active_heartbeat_count()
    }

    /// Returns whether strict ADR-005 §3.5.1 signed `BlobFreshnessCommitment` enforcement
    /// is enabled for every resource read (`VEIL_REQUIRE_BLOB_COMMITMENTS`).
    #[must_use]
    pub fn require_blob_commitments(&self) -> bool {
        self.require_blob_commitments
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Updates strict client-side `BlobFreshnessCommitment` enforcement at runtime.
    pub fn set_require_blob_commitments(&self, require: bool) {
        self.require_blob_commitments
            .store(require, std::sync::atomic::Ordering::Release);
    }

    /// Returns the shared handle-anchored [`EncryptedDraftStore`] owned by this desktop state.
    #[must_use]
    pub fn draft_store(&self) -> Arc<EncryptedDraftStore> {
        Arc::clone(&self.draft_store)
    }

    /// Replaces this state's [`EncryptedDraftStore`] configuration while sharing its clock
    /// (useful for deterministic TTL/quota tests and custom draft store policies).
    pub fn with_draft_store_config(
        mut self,
        draft_config: DraftStoreConfig,
    ) -> Result<Self, DesktopError> {
        self.draft_store = Arc::new(EncryptedDraftStore::with_config_and_clock(
            draft_config,
            Arc::clone(&self.clock),
        )?);
        Ok(self)
    }

    /// Returns the configured OS memory-pinning policy enforced during local device keystore unlocks.
    #[must_use]
    pub const fn keystore_memory_lock_policy(&self) -> MemoryLockPolicy {
        self.config.keystore_memory_lock_policy
    }

    /// Advances the monotonic login generation while `self.session` is held,
    /// invalidating any older in-flight `login()` attempts.
    fn bump_login_generation_locked(&self, _slot: &SessionSlot) -> u64 {
        self.login_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .wrapping_add(1)
    }

    fn is_login_generation_current_locked(&self, _slot: &SessionSlot, expected: u64) -> bool {
        self.login_generation
            .load(std::sync::atomic::Ordering::SeqCst)
            == expected
    }

    /// Marks the main window close as approved by the user (after dirty-tab confirmation)
    /// so `WindowEvent::CloseRequested` proceeds with purge and teardown without re-prompting.
    pub fn approve_window_close(&self) {
        self.window_close_approved
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Returns `true` if the user has already approved closing the main window.
    #[must_use]
    pub fn is_window_close_approved(&self) -> bool {
        self.window_close_approved
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Returns the active [`SandboxPostureManager`] governing OS sandbox enforcement.
    #[must_use]
    pub fn sandbox_posture_manager(&self) -> Arc<SandboxPostureManager> {
        Arc::clone(&lock_unpoisoned(&self.sandbox_posture))
    }

    /// Replaces the [`SandboxPostureManager`] (enabling deterministic cross-platform DI in tests).
    pub fn attach_sandbox_posture(&self, manager: Arc<SandboxPostureManager>) {
        if let Ok(mut guard) = self.sandbox_posture.lock() {
            *guard = manager;
        } else {
            tracing::error!(
                "sandbox posture manager mutex poisoned during attach; keeping fail-closed state"
            );
        }
    }

    /// Verifies that the active OS sandbox posture satisfies configured enforcement policy,
    /// failing closed on strict-mode non-compliance or mutex poisoning.
    pub fn ensure_sandbox_allowed(&self) -> Result<(), DesktopError> {
        let manager = match self.sandbox_posture.lock() {
            Ok(guard) => Arc::clone(&guard),
            Err(_poisoned) => {
                return Err(DesktopError::SecurityPolicyViolation(
                    "sandbox posture state lock poisoned; failing closed".to_owned(),
                ));
            }
        };
        manager.ensure_sandbox_allowed()
    }

    /// Returns the combined non-secret security posture snapshot (`get_security_posture`).
    #[must_use]
    pub fn security_posture(&self) -> DesktopSecurityPostureDto {
        let display_snapshot = self.display_protection_manager().map(|mgr| mgr.snapshot());
        self.sandbox_posture_manager()
            .snapshot(display_snapshot, self.csp_enforced)
    }

    /// Returns the active blind storage backend kind
    /// (`nextcloud`, `nextcloud-local`, `s3`, `onedrive`, `gdrive`).
    #[must_use]
    pub const fn storage_backend_kind(&self) -> &'static str {
        self.config.storage_backend.kind()
    }

    /// Returns whether the active blind storage backend is configured and ready.
    #[must_use]
    pub fn is_storage_configured(&self) -> bool {
        if lock_unpoisoned(&self.custom_storage_backend).is_some() {
            return true;
        }
        match &self.config.storage_backend {
            StorageBackendConfig::Nextcloud(Some(_))
            | StorageBackendConfig::S3(_)
            | StorageBackendConfig::OneDrive { .. }
            | StorageBackendConfig::GoogleDrive { .. } => true,
            StorageBackendConfig::Nextcloud(None) => false,
            StorageBackendConfig::NextcloudLocal { .. } => {
                self.effective_nextcloud_sync_root().is_some()
            }
        }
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

    /// Registers a subsystem synchronization hook invoked whenever an open active document
    /// session's `(virtual_path, original_filename)` is updated after a rename or move.
    ///
    /// Hooks are strictly invoked AFTER releasing `DesktopAppState::session` and
    /// `DesktopAppState::active_documents` locks.
    pub fn register_document_path_sync_hook<F>(&self, hook: F)
    where
        F: Fn(Uuid, &str, &str) -> bool + Send + Sync + 'static,
    {
        lock_unpoisoned(&self.document_path_sync_hooks).push(Arc::new(hook));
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
            key_wrap_algorithms: vec![
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm
                    .as_str()
                    .to_owned(),
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305
                    .as_str()
                    .to_owned(),
                KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
                    .as_str()
                    .to_owned(),
                KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305
                    .as_str()
                    .to_owned(),
            ],
            server_url: self.api.base_url().to_owned(),
            nextcloud_url: match &self.config.storage_backend {
                StorageBackendConfig::Nextcloud(Some(cfg)) => cfg.base_url.clone(),
                _ => self.config.nextcloud_url.clone(),
            },
            storage_backend: self.config.storage_backend.kind().to_owned(),
            storage_configured: self.is_storage_configured(),
            sync_root_configured: self.effective_nextcloud_sync_root().is_some(),
            platform: std::env::consts::OS.to_owned(),
            csp_enforced: self.csp_enforced,
            keystore_memory_lock_policy: keystore_memory_lock_policy_label(
                self.config.keystore_memory_lock_policy,
            )
            .to_owned(),
            open_document_sessions: self.open_document_session_count(),
        }
    }

    /// Returns the current non-secret session lifecycle snapshot (`session_state`),
    /// enforcing `access_expires_at` on `Authenticated`/`PendingTotp` sessions and
    /// pruning expired `claim_expires_at` document sessions deterministically.
    ///
    /// Preserves strictly acyclic lock order (`session` -> `active_documents`) and drops
    /// BOTH locks before invoking purge, per-document close hooks, or non-secret keystore
    /// posture probing.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn session_state(&self) -> SessionStateDto {
        let now = self.now();
        // Acquire `session` -> `active_documents` in canonical lock order for a consistent snapshot.
        let mut slot = lock_unpoisoned(&self.session);

        // Enforce `access_expires_at` fail-closed before reporting session state.
        match &*slot {
            SessionSlot::Authenticated {
                access_expires_at, ..
            } if now >= *access_expires_at => {
                let drained = self.transition_expired_session_locked(&mut slot);
                let mut locked_dto = match &*slot {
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
                        vault_unlocked: false,
                        access_expires_at: None,
                        refresh_expires_at: None,
                        step_up_expires_at: None,
                        active_device_id: active_device_id.clone(),
                        crypto_posture: None,
                        device_key_algorithm: None,
                        open_document_sessions: Vec::new(),
                    },
                    _ => unreachable!(
                        "transition_expired_session_locked transitions Authenticated to Locked"
                    ),
                };
                drop(slot);
                self.finalize_expired_session_purge(drained);
                self.populate_session_crypto_posture(&mut locked_dto);
                return locked_dto;
            }
            SessionSlot::PendingTotp {
                handle,
                access_expires_at,
                ..
            } if now >= *access_expires_at => {
                handle.purge_now();
                *slot = SessionSlot::Unauthenticated;
                let drained = {
                    let mut docs = lock_unpoisoned(&self.active_documents);
                    drain_active_documents_locked(&mut docs)
                };
                drop(slot);
                self.finalize_expired_session_purge(drained);
                return SessionStateDto {
                    status: SessionLifecycleStatus::Unauthenticated,
                    server_url: self.api.base_url().to_owned(),
                    user_id: None,
                    username: None,
                    session_id: None,
                    role: None,
                    totp_enrolled: false,
                    totp_verified: false,
                    step_up_valid: false,
                    vault_unlocked: false,
                    access_expires_at: None,
                    refresh_expires_at: None,
                    step_up_expires_at: None,
                    active_device_id: None,
                    crypto_posture: None,
                    device_key_algorithm: None,
                    open_document_sessions: Vec::new(),
                };
            }
            _ => {}
        }

        // Enforce `claim_expires_at` across all open documents under canonical lock order,
        // collecting expired sessions to purge strictly AFTER dropping both locks.
        let (open_document_sessions, expired_docs) = {
            let mut docs_state = lock_unpoisoned(&self.active_documents);
            let expired_ids: Vec<Uuid> = docs_state
                .docs
                .iter()
                .filter(|(_, doc)| now >= doc.summary.claim_expires_at)
                .map(|(id, _)| *id)
                .collect();
            let mut expired = Vec::with_capacity(expired_ids.len());
            for doc_id in expired_ids {
                if let Some(doc) = docs_state.docs.remove(&doc_id) {
                    expired.push((doc_id, doc));
                }
            }
            let active_summaries: Vec<OpenDocumentSessionDto> = docs_state
                .docs
                .values()
                .map(|doc| doc.summary.clone())
                .collect();
            (active_summaries, expired)
        };

        let mut dto = match &*slot {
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
                vault_unlocked: false,
                access_expires_at: None,
                refresh_expires_at: None,
                step_up_expires_at: None,
                active_device_id: None,
                crypto_posture: None,
                device_key_algorithm: None,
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
                vault_unlocked: false,
                access_expires_at: Some(*access_expires_at),
                refresh_expires_at: None,
                step_up_expires_at: None,
                active_device_id: active_device_id.clone(),
                crypto_posture: None,
                device_key_algorithm: None,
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
                refresh_expires_at,
                step_up_expires_at,
                active_device_id,
                unlocked_vault,
                ..
            } => {
                let step_up_valid = step_up_expires_at.is_some_and(|exp| exp > now);
                let vault_unlocked = unlocked_vault
                    .as_ref()
                    .is_some_and(|(_, vault_handle)| !vault_handle.is_purged());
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
                    vault_unlocked,
                    access_expires_at: Some(*access_expires_at),
                    refresh_expires_at: Some(*refresh_expires_at),
                    step_up_expires_at: *step_up_expires_at,
                    active_device_id: active_device_id.clone(),
                    crypto_posture: None,
                    device_key_algorithm: None,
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
                vault_unlocked: false,
                access_expires_at: None,
                refresh_expires_at: None,
                step_up_expires_at: None,
                active_device_id: active_device_id.clone(),
                crypto_posture: None,
                device_key_algorithm: None,
                open_document_sessions,
            },
        };
        drop(slot);

        for (doc_id, expired_doc) in expired_docs {
            let _ = expired_doc.purge_and_close();
            drop(expired_doc);
            let _ = self.notify_document_closed(doc_id);
        }

        self.populate_session_crypto_posture(&mut dto);
        dto
    }

    /// Inspects strictly non-secret local keystore metadata for `dto.active_device_id`
    /// without unlocking any private key bytes, populating `crypto_posture` and
    /// `device_key_algorithm` on `dto`.
    fn populate_session_crypto_posture(&self, dto: &mut SessionStateDto) {
        let (Some(user_id), Some(raw_dev_id)) =
            (dto.user_id.as_deref(), dto.active_device_id.as_deref())
        else {
            return;
        };
        let Ok(device_id) = DeviceId::new(raw_dev_id) else {
            return;
        };
        let path = self.store.device_keystore_path(&device_id);
        let Ok(ks) = EncryptedDeviceKeystore::load(&path) else {
            return;
        };
        if ks.user_id != user_id || ks.device_id != device_id.as_str() {
            return;
        }
        if let (Ok(posture), Ok(alg)) = (ks.crypto_posture(), ks.device_key_algorithm()) {
            dto.crypto_posture = Some(posture.to_owned());
            dto.device_key_algorithm = Some(alg.as_str().to_owned());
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

        let expected_login_gen = {
            let slot = lock_unpoisoned(&self.session);
            self.bump_login_generation_locked(&slot)
        };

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
                let still_current = {
                    let slot = lock_unpoisoned(&self.session);
                    self.is_login_generation_current_locked(&slot, expected_login_gen)
                };
                if !still_current {
                    code.purge();
                    return Err(self.abort_stale_login_session(local_session).await);
                }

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
                        let tokens = RevokeSessionTokens {
                            access_token: local_session.access_token.clone(),
                            refresh_token: local_session.refresh_token.clone(),
                            access_expires_at: local_session.access_expires_at,
                        };
                        local_session.purge();
                        let _ = self.revoke_tokens_remote(&tokens).await;
                        drop(tokens);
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
                self.commit_login_session_slot(expected_login_gen, local_session, |handle| {
                    SessionSlot::PendingTotp {
                        handle,
                        user_id: user_id.clone(),
                        username,
                        session_id,
                        role,
                        totp_enrolled,
                        access_expires_at,
                        active_device_id,
                    }
                })
                .await?;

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
        let refresh_expires_at = local_session.refresh_expires_at;
        let step_up_expires_at = local_session.step_up_expires_at;
        let active_device_id = local_session.active_device_id.clone();
        self.commit_login_session_slot(expected_login_gen, local_session, |handle| {
            SessionSlot::Authenticated {
                handle,
                user_id: user_id.clone(),
                username,
                session_id,
                role,
                totp_enrolled,
                totp_verified,
                access_expires_at,
                refresh_expires_at,
                refresh_epoch: 0,
                step_up_expires_at,
                active_device_id,
                unlocked_vault: None,
            }
        })
        .await?;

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

        let (access_token_handle, expected_session_id) = {
            let now = self.now();
            let mut slot = lock_unpoisoned(&self.session);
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
                    handle,
                    session_id,
                    access_expires_at,
                    ..
                }
                | SessionSlot::Authenticated {
                    handle,
                    session_id,
                    access_expires_at,
                    ..
                } => {
                    if now >= *access_expires_at {
                        code.purge();
                        let drained = self.transition_expired_session_locked(&mut slot);
                        drop(slot);
                        self.finalize_expired_session_purge(drained);
                        return Err(DesktopError::SessionLocked(
                            "desktop session access token expired; re-authenticate to unlock"
                                .to_owned(),
                        ));
                    }
                    let access_token = handle.with_lock(|session| {
                        if session.is_purged() || session.access_token.is_empty() {
                            None
                        } else {
                            Some(session.access_token.clone())
                        }
                    });
                    let Some(access_token) = access_token else {
                        code.purge();
                        return Err(DesktopError::SessionLocked(
                            "desktop session access token is unavailable; re-authenticate to unlock"
                                .to_owned(),
                        ));
                    };
                    (op_registry.register_secret(access_token), *session_id)
                }
            }
        };

        let mut token_snapshot = access_token_handle.with_lock(|v| v.clone());
        let verify_res = self.api.totp_verify(&token_snapshot, &code).await;
        token_snapshot.purge();
        code.purge();
        access_token_handle.purge_now();
        let mut assertion = verify_res?;

        // Verify session continuity & access-token non-expiry under `self.session`
        // BEFORE committing the step-up assertion in place (and never write tokens to
        // disk). Mutating the live `handle` in place preserves any tokens/expiries
        // rotated concurrently by `refresh_session()`, as well as `unlocked_vault`
        // and open document sessions.
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        let log_user_id = match &mut *slot {
            SessionSlot::PendingTotp {
                handle,
                session_id: cur,
                access_expires_at: cur_expires_at,
                active_device_id: cur_dev,
                ..
            } if *cur == expected_session_id => {
                if now >= *cur_expires_at {
                    assertion.step_up_token.purge();
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired while verifying TOTP; re-authenticate to unlock"
                            .to_owned(),
                    ));
                }
                let mut step_up_token = Some(assertion.step_up_token);
                let promoted = handle.with_lock(|session| {
                    if session.is_purged() {
                        if let Some(mut unused) = step_up_token.take() {
                            unused.purge();
                        }
                        return None;
                    }
                    if let Some(mut old_step_up) =
                        std::mem::replace(&mut session.step_up_token, step_up_token.take())
                    {
                        old_step_up.purge();
                    }
                    session.totp_enrolled = assertion.totp_confirmed;
                    session.step_up_verified_at = Some(assertion.verified_at);
                    session.step_up_expires_at = Some(assertion.expires_at);
                    if session.active_device_id.is_none() {
                        if let Some(ref dev) = *cur_dev {
                            session.active_device_id = Some(dev.clone());
                        }
                    }
                    Some((
                        session.access_expires_at,
                        session.refresh_expires_at,
                        session.active_device_id.clone(),
                    ))
                });
                let Some((live_access_expires_at, live_refresh_expires_at, effective_device_id)) =
                    promoted
                else {
                    return Err(DesktopError::SessionLocked(
                        "session state changed while verifying TOTP; please authenticate again"
                            .to_owned(),
                    ));
                };
                let SessionSlot::PendingTotp {
                    handle,
                    user_id,
                    username,
                    session_id,
                    role,
                    ..
                } = std::mem::replace(&mut *slot, SessionSlot::Unauthenticated)
                else {
                    return Err(DesktopError::SessionLocked(
                        "session state changed while verifying TOTP; please authenticate again"
                            .to_owned(),
                    ));
                };
                let log_user_id = user_id.clone();
                *slot = SessionSlot::Authenticated {
                    handle,
                    user_id,
                    username,
                    session_id,
                    role,
                    totp_enrolled: assertion.totp_confirmed,
                    totp_verified: true,
                    access_expires_at: live_access_expires_at,
                    refresh_expires_at: live_refresh_expires_at,
                    refresh_epoch: 0,
                    step_up_expires_at: Some(assertion.expires_at),
                    active_device_id: effective_device_id,
                    unlocked_vault: None,
                };
                log_user_id
            }
            SessionSlot::Authenticated {
                handle,
                user_id,
                session_id: cur,
                totp_enrolled,
                totp_verified,
                access_expires_at: cur_expires_at,
                step_up_expires_at,
                active_device_id,
                ..
            } if *cur == expected_session_id => {
                if now >= *cur_expires_at {
                    assertion.step_up_token.purge();
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired while verifying TOTP; re-authenticate to unlock"
                            .to_owned(),
                    ));
                }
                let mut step_up_token = Some(assertion.step_up_token);
                let (applied, synced_device_id) = handle.with_lock(|session| {
                    if session.is_purged() {
                        if let Some(mut unused) = step_up_token.take() {
                            unused.purge();
                        }
                        return (false, None);
                    }
                    if let Some(mut old_step_up) =
                        std::mem::replace(&mut session.step_up_token, step_up_token.take())
                    {
                        old_step_up.purge();
                    }
                    session.totp_enrolled = assertion.totp_confirmed;
                    session.step_up_verified_at = Some(assertion.verified_at);
                    session.step_up_expires_at = Some(assertion.expires_at);
                    if session.active_device_id.is_none() {
                        if let Some(ref dev) = *active_device_id {
                            session.active_device_id = Some(dev.clone());
                        }
                    }
                    (true, session.active_device_id.clone())
                });
                if !applied {
                    return Err(DesktopError::SessionLocked(
                        "session state changed while verifying TOTP; please authenticate again"
                            .to_owned(),
                    ));
                }
                *totp_enrolled = assertion.totp_confirmed;
                *totp_verified = true;
                *step_up_expires_at = Some(assertion.expires_at);
                if active_device_id.is_none() {
                    *active_device_id = synced_device_id;
                }
                user_id.clone()
            }
            _ => {
                assertion.step_up_token.purge();
                return Err(DesktopError::SessionLocked(
                    "session state changed while verifying TOTP; please authenticate again"
                        .to_owned(),
                ));
            }
        };
        drop(slot);

        tracing::info!(
            user_id = %log_user_id,
            session_id = %expected_session_id,
            "verified TOTP step-up assertion in RAM"
        );
        Ok(self.session_state())
    }

    /// Unlocks the enrolled local device keystore into RAM-only [`PurgeRegistry`]-tracked
    /// session memory (`unlock_vault`) so subsequent workspace/document operations execute
    /// without repeated passphrase entry until lock, logout, expiry, window close, or exit.
    ///
    /// Runs Argon2id KDF strictly off `self.session` via [`tokio::task::spawn_blocking`],
    /// scrubs the passphrase immediately, and re-verifies `session_id` + non-expiry before
    /// installing the unlocked keypair handle.
    #[allow(clippy::too_many_lines)]
    pub async fn unlock_vault(
        &self,
        mut request: UnlockVaultRequest,
    ) -> Result<SessionStateDto, DesktopError> {
        if request.passphrase.is_empty() {
            request.passphrase.purge();
            return Err(DesktopError::InvalidInput(
                "keystore passphrase must not be empty".to_owned(),
            ));
        }

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());

        let (expected_session_id, expected_user_id, device_id) = {
            let now = self.now();
            let mut slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Unauthenticated => {
                    request.passphrase.purge();
                    return Err(DesktopError::NotAuthenticated(
                        "no active desktop session; log in first".to_owned(),
                    ));
                }
                SessionSlot::PendingTotp { .. } => {
                    request.passphrase.purge();
                    return Err(DesktopError::TotpRequired(
                        "complete TOTP verification before unlocking the local vault".to_owned(),
                    ));
                }
                SessionSlot::Locked { .. } => {
                    request.passphrase.purge();
                    return Err(DesktopError::SessionLocked(
                        "desktop session is locked; re-authenticate to unlock".to_owned(),
                    ));
                }
                SessionSlot::Authenticated {
                    handle,
                    user_id,
                    session_id,
                    access_expires_at,
                    ..
                } => {
                    if now >= *access_expires_at {
                        request.passphrase.purge();
                        let drained = self.transition_expired_session_locked(&mut slot);
                        drop(slot);
                        self.finalize_expired_session_purge(drained);
                        return Err(DesktopError::SessionLocked(
                            "desktop session access token expired; re-authenticate to unlock"
                                .to_owned(),
                        ));
                    }
                    let dev = match handle.with_lock(|session| {
                        resolve_device_id(session, request.device_id.as_deref())
                    }) {
                        Ok(dev) => dev,
                        Err(err) => {
                            request.passphrase.purge();
                            return Err(err);
                        }
                    };
                    (*session_id, user_id.clone(), dev)
                }
            }
        };

        let path = self.store.device_keystore_path(&device_id);
        if !path.exists() {
            request.passphrase.purge();
            return Err(DesktopError::Config(format!(
                "local encrypted device keystore not found for `{device_id}`"
            )));
        }
        let keystore = match EncryptedDeviceKeystore::load(&path) {
            Ok(ks) => ks,
            Err(err) => {
                request.passphrase.purge();
                return Err(err.into());
            }
        };
        if keystore.user_id != expected_user_id || keystore.device_id != device_id.as_str() {
            request.passphrase.purge();
            return Err(DesktopError::Config(
                "local device keystore account/device binding does not match active session"
                    .to_owned(),
            ));
        }

        let mut passphrase = request.passphrase;
        let kdf_registry = op_registry.clone();
        let lock_policy = self.config.keystore_memory_lock_policy;
        let unlock_join = tokio::task::spawn_blocking(move || {
            let res = keystore.unlock_with_policy(&passphrase, &kdf_registry, lock_policy);
            passphrase.purge();
            res
        })
        .await;
        let keypair = match unlock_join {
            Ok(Ok(kp)) => kp,
            Ok(Err(err)) => return Err(map_keystore_unlock_error(err, lock_policy)),
            Err(join_err) => {
                return Err(DesktopError::Runtime(format!(
                    "vault unlock worker terminated unexpectedly: {join_err}"
                )));
            }
        };
        if lock_policy == MemoryLockPolicy::BestEffort && !keypair.is_locked() {
            tracing::warn!(
                keystore_memory_lock_policy = "best_effort",
                "local device keystore unlocked without OS page pinning due to explicit best_effort policy"
            );
        }

        let new_vault_handle = self.session_registry.register_secret(keypair);

        // Re-verify exact session continuity & access-token non-expiry under `self.session`
        // BEFORE installing the unlocked vault handle (purging immediately on any race).
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &mut *slot {
            SessionSlot::Authenticated {
                handle,
                session_id,
                access_expires_at,
                active_device_id,
                unlocked_vault,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    new_vault_handle.purge_now();
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired while unlocking local vault".to_owned(),
                    ));
                }
                if let Some((_, prev_vault_handle)) = unlocked_vault.take() {
                    prev_vault_handle.purge_now();
                }
                let dev_str = device_id.as_str().to_owned();
                if active_device_id.as_deref() != Some(dev_str.as_str()) {
                    *active_device_id = Some(dev_str.clone());
                    handle.with_lock(|s| {
                        s.active_device_id = Some(dev_str);
                    });
                }
                *unlocked_vault = Some((device_id.clone(), new_vault_handle));
            }
            _ => {
                new_vault_handle.purge_now();
                return Err(DesktopError::SessionLocked(
                    "session state changed while unlocking local vault; please authenticate again"
                        .to_owned(),
                ));
            }
        }
        drop(slot);

        tracing::info!(
            session_id = %expected_session_id,
            "unlocked local device vault in RAM-only session memory"
        );
        Ok(self.session_state())
    }

    /// Rotates the active authenticated session's access and refresh tokens in place
    /// via `POST /v1/auth/refresh` without disturbing `unlocked_vault`, step-up state,
    /// or open document sessions.
    ///
    /// Security and concurrency invariants:
    /// - Rejects `Unauthenticated`, `PendingTotp`, `Locked`, and expired refresh windows.
    /// - Serializes concurrent refresh attempts via `self.refresh_lock` (held strictly
    ///   outside `self.session`) and coalesces overlapping callers via `refresh_epoch` so
    ///   single-use refresh tokens are never reused.
    /// - Captures a `PurgeRegistry`-tracked zeroizing copy of `refresh_token` under
    ///   `self.session`, releases `self.session` before awaiting network I/O, and purges
    ///   the temporary copy immediately regardless of outcome.
    /// - Re-verifies `session_id`, `user_id`, and non-purged `SessionSlot::Authenticated`
    ///   continuity post-await before rotating tokens in place, discarding/purging
    ///   returned tokens fail-closed if the session locked, logged out, or switched.
    /// - Does not reset or extend any idle auto-lock state.
    pub async fn refresh_session(&self) -> Result<SessionStateDto, DesktopError> {
        let (initial_session_id, initial_refresh_epoch) = self.preflight_refresh_session()?;

        // Serialize concurrent refresh attempts strictly outside `self.session` so
        // `lock_session` / `logout` are never blocked by an in-flight HTTP refresh.
        let refresh_guard = self.refresh_lock.lock().await;

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());

        let Some((refresh_token_handle, expected_session_id, expected_user_id, refresh_vault)) =
            self.prepare_refresh_token(initial_session_id, initial_refresh_epoch, &op_registry)?
        else {
            drop(refresh_guard);
            return Ok(self.session_state());
        };

        let (refresh_api, dpop_attached) = match refresh_vault {
            Some((ref dev_id, ref handle)) if !handle.is_purged() => {
                (self.api_client_for_keypair(dev_id, handle), true)
            }
            _ => (self.api.with_clock(Arc::clone(&self.clock)), false),
        };

        let mut token_snapshot = refresh_token_handle.with_lock(|t| t.clone());
        let refresh_res = refresh_api.refresh(&token_snapshot).await;
        token_snapshot.purge();
        refresh_token_handle.purge_now();
        let issued = match refresh_res {
            Ok(issued) => issued,
            Err(err) => {
                if matches!(
                    &err,
                    CliError::Server { status: 401, code, .. } if code == "DPOP_PROOF_MISSING"
                ) && !dpop_attached
                {
                    drop(refresh_guard);
                    return Err(DesktopError::VaultLocked(
                        "session is bound to a device; unlock Veil to refresh session".to_owned(),
                    ));
                }
                if matches!(&err, CliError::Crypto(CryptoError::SecretPurged)) {
                    let still_authenticated = {
                        let slot = lock_unpoisoned(&self.session);
                        matches!(
                            &*slot,
                            SessionSlot::Authenticated { session_id, .. }
                                if *session_id == expected_session_id
                        )
                    };
                    if still_authenticated {
                        drop(refresh_guard);
                        return Err(DesktopError::VaultLocked(
                            "local vault keypair was purged; unlock Veil to refresh session"
                                .to_owned(),
                        ));
                    }
                }
                let desktop_err = DesktopError::from(err);
                let force_purge = Self::is_authoritative_refresh_revocation(&desktop_err);
                self.purge_session_if_matching(expected_session_id, !force_purge);
                drop(refresh_guard);
                return Err(desktop_err);
            }
        };

        let outcome = self.commit_refreshed_session(expected_session_id, &expected_user_id, issued);
        drop(refresh_guard);
        match outcome {
            CommitRefreshOutcome::Committed => {}
            CommitRefreshOutcome::Rejected(err) => return Err(err),
            CommitRefreshOutcome::LoggedOutOrphan(orphan_tokens) => {
                let tok_handle = op_registry.register_secret(orphan_tokens);
                let tokens = tok_handle.with_lock(|v| RevokeSessionTokens {
                    access_token: v.access_token.clone(),
                    refresh_token: v.refresh_token.clone(),
                    access_expires_at: v.access_expires_at,
                });
                let _ = self.revoke_tokens_remote(&tokens).await;
                drop(tokens);
                tok_handle.purge_now();
                tracing::warn!(
                    session_id = %expected_session_id,
                    "revoked rotated session tokens after concurrent logout raced in-flight refresh"
                );
                return Err(DesktopError::SessionLocked(
                    "session logged out while refreshing; please authenticate again".to_owned(),
                ));
            }
        }

        tracing::info!(
            user_id = %expected_user_id,
            session_id = %expected_session_id,
            "rotated desktop session tokens in RAM"
        );
        Ok(self.session_state())
    }

    fn is_authoritative_refresh_revocation(err: &DesktopError) -> bool {
        matches!(
            err,
            DesktopError::Server { code, .. }
                if code.eq_ignore_ascii_case("SESSION_REVOKED")
                    || code.eq_ignore_ascii_case("ACCOUNT_INACTIVE")
                    || code.eq_ignore_ascii_case("DPOP_DEVICE_REVOKED")
                    || code.eq_ignore_ascii_case("DPOP_SESSION_DEVICE_MISMATCH")
        )
    }

    fn purge_session_if_matching(&self, expected_session_id: Uuid, require_access_expired: bool) {
        let now = self.now();
        let drained = {
            let mut slot = lock_unpoisoned(&self.session);
            let should_purge = matches!(
                &*slot,
                SessionSlot::Authenticated {
                    session_id,
                    access_expires_at,
                    ..
                } if *session_id == expected_session_id
                    && (!require_access_expired || now >= *access_expires_at)
            );
            if should_purge {
                Some(self.transition_expired_session_locked(&mut slot))
            } else {
                None
            }
        };
        if let Some(drained) = drained {
            self.finalize_expired_session_purge(drained);
        }
    }

    fn preflight_refresh_session(&self) -> Result<(Uuid, u64), DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "TOTP verification is required before refreshing the session".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "session is locked; log in again to unlock".to_owned(),
            )),
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                refresh_expires_at,
                refresh_epoch,
                ..
            } => {
                if now >= *refresh_expires_at {
                    if now >= *access_expires_at {
                        let drained = self.transition_expired_session_locked(&mut slot);
                        drop(slot);
                        self.finalize_expired_session_purge(drained);
                    }
                    return Err(DesktopError::SessionLocked(
                        "desktop session refresh token expired; re-authenticate to unlock"
                            .to_owned(),
                    ));
                }
                Ok((*session_id, *refresh_epoch))
            }
        }
    }

    #[allow(clippy::type_complexity)]
    fn prepare_refresh_token(
        &self,
        initial_session_id: Uuid,
        initial_refresh_epoch: u64,
        op_registry: &PurgeRegistry,
    ) -> Result<
        Option<(
            SharedSecretHandle<SecretText>,
            Uuid,
            String,
            Option<(DeviceId, SharedSecretHandle<UnlockedDeviceKeypair>)>,
        )>,
        DesktopError,
    > {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "TOTP verification is required before refreshing the session".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "session is locked; log in again to unlock".to_owned(),
            )),
            SessionSlot::Authenticated {
                handle,
                user_id,
                session_id,
                access_expires_at,
                refresh_expires_at,
                refresh_epoch,
                unlocked_vault,
                ..
            } => {
                if *session_id != initial_session_id {
                    return Err(DesktopError::SessionLocked(
                        "session state changed while refreshing; please authenticate again"
                            .to_owned(),
                    ));
                }
                if *refresh_epoch != initial_refresh_epoch && now < *access_expires_at {
                    return Ok(None);
                }
                if now >= *refresh_expires_at {
                    if now >= *access_expires_at {
                        let drained = self.transition_expired_session_locked(&mut slot);
                        drop(slot);
                        self.finalize_expired_session_purge(drained);
                    }
                    return Err(DesktopError::SessionLocked(
                        "desktop session refresh token expired; re-authenticate to unlock"
                            .to_owned(),
                    ));
                }
                let refresh_token = handle.with_lock(|session| {
                    if session.is_purged() || session.refresh_token.is_empty() {
                        None
                    } else {
                        Some(session.refresh_token.clone())
                    }
                });
                let Some(refresh_token) = refresh_token else {
                    if now >= *access_expires_at {
                        let drained = self.transition_expired_session_locked(&mut slot);
                        drop(slot);
                        self.finalize_expired_session_purge(drained);
                    }
                    return Err(DesktopError::SessionLocked(
                        "desktop session refresh token is unavailable; re-authenticate to unlock"
                            .to_owned(),
                    ));
                };
                let vault_snapshot = unlocked_vault.clone();
                let token_handle = op_registry.register_secret(refresh_token);
                Ok(Some((
                    token_handle,
                    *session_id,
                    user_id.clone(),
                    vault_snapshot,
                )))
            }
        }
    }

    fn commit_refreshed_session(
        &self,
        expected_session_id: Uuid,
        expected_user_id: &str,
        mut issued: veil_cli::IssuedSessionDto,
    ) -> CommitRefreshOutcome {
        if issued.session_id != expected_session_id || issued.user_id != expected_user_id {
            issued.access_token.purge();
            issued.refresh_token.purge();
            self.purge_session_if_matching(expected_session_id, true);
            return CommitRefreshOutcome::Rejected(DesktopError::SecurityPolicyViolation(
                "server returned refreshed tokens for a different session or user".to_owned(),
            ));
        }
        if issued.access_token.is_empty() || issued.refresh_token.is_empty() {
            issued.access_token.purge();
            issued.refresh_token.purge();
            self.purge_session_if_matching(expected_session_id, true);
            return CommitRefreshOutcome::Rejected(DesktopError::SecurityPolicyViolation(
                "server returned empty session tokens on refresh".to_owned(),
            ));
        }
        let now = self.now();
        if now >= issued.access_expires_at || now >= issued.refresh_expires_at {
            issued.access_token.purge();
            issued.refresh_token.purge();
            self.purge_session_if_matching(expected_session_id, true);
            return CommitRefreshOutcome::Rejected(DesktopError::SessionLocked(
                "server returned already-expired session tokens; please authenticate again"
                    .to_owned(),
            ));
        }

        let mut slot = lock_unpoisoned(&self.session);
        match &mut *slot {
            SessionSlot::Authenticated {
                handle,
                user_id,
                session_id,
                role,
                totp_enrolled,
                access_expires_at,
                refresh_expires_at,
                refresh_epoch,
                ..
            } if *session_id == expected_session_id && user_id == expected_user_id => {
                let rotated = handle.with_lock(|session| {
                    if session.is_purged() {
                        issued.access_token.purge();
                        issued.refresh_token.purge();
                        return false;
                    }
                    let mut old_access =
                        std::mem::replace(&mut session.access_token, issued.access_token);
                    let mut old_refresh =
                        std::mem::replace(&mut session.refresh_token, issued.refresh_token);
                    old_access.purge();
                    old_refresh.purge();
                    session.access_expires_at = issued.access_expires_at;
                    session.refresh_expires_at = issued.refresh_expires_at;
                    session.role.clone_from(&issued.role);
                    session.totp_enrolled = issued.totp_enrolled;
                    true
                });
                if !rotated {
                    if now >= *access_expires_at {
                        let drained = self.transition_expired_session_locked(&mut slot);
                        drop(slot);
                        self.finalize_expired_session_purge(drained);
                    }
                    return CommitRefreshOutcome::Rejected(DesktopError::SessionLocked(
                        "session state changed while refreshing; please authenticate again"
                            .to_owned(),
                    ));
                }
                *access_expires_at = issued.access_expires_at;
                *refresh_expires_at = issued.refresh_expires_at;
                *role = issued.role;
                *totp_enrolled = issued.totp_enrolled;
                *refresh_epoch = refresh_epoch.saturating_add(1);
                CommitRefreshOutcome::Committed
            }
            SessionSlot::Unauthenticated => {
                CommitRefreshOutcome::LoggedOutOrphan(RevokeSessionTokens {
                    access_token: issued.access_token,
                    refresh_token: issued.refresh_token,
                    access_expires_at: issued.access_expires_at,
                })
            }
            _ => {
                issued.access_token.purge();
                issued.refresh_token.purge();
                CommitRefreshOutcome::Rejected(DesktopError::SessionLocked(
                    "session state changed while refreshing; please authenticate again".to_owned(),
                ))
            }
        }
    }

    async fn revoke_tokens_remote(
        &self,
        tokens: &RevokeSessionTokens,
    ) -> Result<(), veil_cli::CliError> {
        if self.now() < tokens.access_expires_at && !tokens.access_token.is_empty() {
            match self.api.logout(&tokens.access_token).await {
                Ok(()) => return Ok(()),
                Err(veil_cli::CliError::Server { status: 401, .. })
                    if !tokens.refresh_token.is_empty() => {}
                Err(err) => return Err(err),
            }
        }
        if tokens.refresh_token.is_empty() {
            self.api.logout(&tokens.access_token).await
        } else {
            self.api.logout_with_refresh(&tokens.refresh_token).await
        }
    }

    async fn abort_stale_login_session(&self, mut local_session: LocalSession) -> DesktopError {
        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let tok_handle = op_registry.register_secret(RevokeSessionTokens {
            access_token: local_session.access_token.clone(),
            refresh_token: local_session.refresh_token.clone(),
            access_expires_at: local_session.access_expires_at,
        });
        local_session.purge();
        let tokens = tok_handle.with_lock(|v| RevokeSessionTokens {
            access_token: v.access_token.clone(),
            refresh_token: v.refresh_token.clone(),
            access_expires_at: v.access_expires_at,
        });
        let _ = self.revoke_tokens_remote(&tokens).await;
        drop(tokens);
        tok_handle.purge_now();
        tracing::warn!(
            "aborted stale in-flight login superseded by concurrent lock, logout, or newer login"
        );
        DesktopError::SessionLocked(
            "login superseded by concurrent lock, logout, or newer login".to_owned(),
        )
    }

    /// Atomically clears the active session, purges all open document sessions,
    /// revokes the active server session (falling back to refresh-token-authenticated
    /// logout when access has expired), and scrubs all in-memory tokens (`logout`).
    #[allow(clippy::too_many_lines)]
    pub async fn logout(&self) -> Result<LogoutResponseDto, DesktopError> {
        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let has_active_heartbeats = self.edit_leases.active_heartbeat_count() > 0;
        let allow_network_lease_release = has_active_heartbeats
            && self
                .ensure_display_capture_protection_for_document_access()
                .is_ok()
            && self.ensure_sandbox_allowed().is_ok();

        // Atomically advance `login_generation`, transition `session` -> `Unauthenticated`,
        // and drain `active_documents` under canonical lock order (`session` -> `active_documents`).
        let (
            token_for_revoke,
            had_local_session,
            logout_user_id,
            logout_session_id,
            taken_vault,
            drained_docs,
        ) = {
            let mut slot = lock_unpoisoned(&self.session);
            let _ = self.bump_login_generation_locked(&slot);
            self.logout_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (extracted, had_session, extracted_user_id, extracted_sid, vault_to_purge) =
                match &mut *slot {
                    SessionSlot::PendingTotp {
                        handle, user_id, ..
                    } => {
                        let tokens = handle.with_lock(|s| RevokeSessionTokens {
                            access_token: s.access_token.clone(),
                            refresh_token: s.refresh_token.clone(),
                            access_expires_at: s.access_expires_at,
                        });
                        handle.purge_now();
                        (
                            Some(op_registry.register_secret(tokens)),
                            true,
                            Some(user_id.clone()),
                            None,
                            None,
                        )
                    }
                    SessionSlot::Authenticated {
                        handle,
                        user_id,
                        session_id,
                        unlocked_vault,
                        ..
                    } => {
                        let tokens = handle.with_lock(|s| RevokeSessionTokens {
                            access_token: s.access_token.clone(),
                            refresh_token: s.refresh_token.clone(),
                            access_expires_at: s.access_expires_at,
                        });
                        handle.purge_now();
                        let taken = unlocked_vault.take();
                        (
                            Some(op_registry.register_secret(tokens)),
                            true,
                            Some(user_id.clone()),
                            Some(*session_id),
                            taken,
                        )
                    }
                    SessionSlot::Locked { user_id, .. } => {
                        (None, true, Some(user_id.clone()), None, None)
                    }
                    SessionSlot::Unauthenticated => (None, false, None, None, None),
                };
            *slot = SessionSlot::Unauthenticated;
            let mut docs = lock_unpoisoned(&self.active_documents);
            let drained = drain_active_documents_locked(&mut docs);
            (
                extracted,
                had_session,
                extracted_user_id,
                extracted_sid,
                vault_to_purge,
                drained,
            )
        };

        // Synchronously cancel all heartbeats, pre-sign single-use `DELETE .../edit-lease`
        // proofs BEFORE zeroizing `taken_vault`, and immediately abort any prior pending
        // release tasks. ZERO private keys or plaintexts survive past the synchronous scrub!
        let taken_leases = self.edit_leases.cancel_all_and_take_unique_resources();
        self.edit_leases.cancel_all_and_abort_pending_releases();
        let mut presigned_releases = Vec::new();
        if allow_network_lease_release
            && !taken_leases.is_empty()
            && let (Some((dev_id, vault_handle)), Some(tok_handle), Some(active_sid)) =
                (&taken_vault, &token_for_revoke, logout_session_id)
            && !vault_handle.is_purged()
            && !tok_handle.is_purged()
        {
            let dpop_api = self.api_client_for_keypair(dev_id, vault_handle);
            tok_handle.with_lock(|tokens| {
                if !tokens.access_token.is_empty() && self.now() < tokens.access_expires_at {
                    for (lease_sid, ws_id, res_id) in taken_leases {
                        if lease_sid != active_sid {
                            continue;
                        }
                        if let Ok(presigned) = dpop_api.presign_release_edit_lease(
                            &tokens.access_token,
                            &ws_id,
                            &res_id,
                        ) {
                            presigned_releases.push(presigned);
                        }
                    }
                }
            });
        }
        if let Some((_, vault_handle)) = taken_vault {
            vault_handle.purge_now();
        }
        let doc_purge = self.purge_drained_documents(drained_docs);
        // Immediately purge all registered session-scoped secrets and trigger subsystem
        // teardown hooks (including active sync watchers) BEFORE awaiting remote HTTP I/O.
        // `token_for_revoke` is tracked in `op_registry`, so remote revocation still runs.
        let session_report = self.session_registry.on_file_close();

        // Wipe all local encrypted drafts belonging to the logging-out user across devices
        // (leaving other users' drafts untouched and never aborting logout RAM purge).
        if let Some(raw_user_id) = logout_user_id {
            self.wipe_user_drafts_on_logout_best_effort(&raw_user_id);
        }

        let session_revoked = if let Some(tok_handle) = token_for_revoke {
            if !presigned_releases.is_empty() {
                let prepared_releases = tok_handle.with_lock(|v| {
                    if v.access_token.is_empty() {
                        return Vec::new();
                    }
                    presigned_releases
                        .iter()
                        .filter_map(|item| {
                            self.api
                                .prepare_presigned_release_edit_lease(&v.access_token, item)
                                .ok()
                        })
                        .collect::<Vec<_>>()
                });
                drop(presigned_releases);
                if !prepared_releases.is_empty() {
                    let deadline = tokio::time::Instant::now()
                        + crate::edit_lease::WINDOW_CLOSE_LEASE_RELEASE_TIMEOUT;
                    let mut join_set = tokio::task::JoinSet::new();
                    for req in prepared_releases {
                        let api_clone = self.api.clone();
                        join_set.spawn(async move {
                            let _ = api_clone
                                .execute_prepared_release_document_edit_lease(req)
                                .await;
                        });
                    }
                    let _ = tokio::time::timeout_at(deadline, async {
                        while join_set.join_next().await.is_some() {}
                    })
                    .await;
                    join_set.abort_all();
                }
            }
            let tokens = tok_handle.with_lock(|v| RevokeSessionTokens {
                access_token: v.access_token.clone(),
                refresh_token: v.refresh_token.clone(),
                access_expires_at: v.access_expires_at,
            });
            let res = self.revoke_tokens_remote(&tokens).await;
            drop(tokens);
            tok_handle.purge_now();
            match res {
                Ok(()) => true,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "local desktop session cleared, but server session revocation could not be confirmed"
                    );
                    false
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

    fn wipe_user_drafts_on_logout_best_effort(&self, raw_user_id: &str) {
        match UserId::new(raw_user_id) {
            Ok(uid) => match self.draft_store.delete_all_for_user(&uid) {
                Ok(deleted_drafts) => {
                    tracing::info!(
                        user_id = %uid,
                        deleted_drafts,
                        "wiped local encrypted drafts for logging-out user"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        user_id = %uid,
                        error_code = err.ipc_code(),
                        "failed to complete local encrypted draft wipe during logout"
                    );
                }
            },
            Err(_) => {
                tracing::warn!(
                    "skipping local encrypted draft wipe during logout due to invalid user_id"
                );
            }
        }
    }

    pub(crate) async fn wipe_user_device_drafts_best_effort(
        &self,
        raw_user_id: &str,
        device_id: &DeviceId,
    ) {
        let Ok(uid) = UserId::new(raw_user_id) else {
            tracing::warn!("skipping local encrypted device draft wipe due to invalid user_id");
            return;
        };
        let draft_store = Arc::clone(&self.draft_store);
        let target_dev = device_id.clone();
        match tokio::task::spawn_blocking(move || {
            draft_store.delete_all_for_user_device(&uid, &target_dev)
        })
        .await
        {
            Ok(Ok(deleted_drafts)) => {
                tracing::info!(
                    device_id = %device_id,
                    deleted_drafts,
                    "wiped local encrypted drafts for revoked device"
                );
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    device_id = %device_id,
                    error_code = err.ipc_code(),
                    "failed to complete local encrypted draft wipe for revoked device"
                );
            }
            Err(_) => {
                tracing::warn!(
                    device_id = %device_id,
                    "local encrypted device draft wipe background task failed to join"
                );
            }
        }
    }

    /// Immediately purges all open document sessions and in-memory session tokens
    /// without revoking the remote account, transitioning into `Locked` (`lock_session`).
    #[must_use]
    pub fn lock_session(&self) -> LockSessionResponseDto {
        // Atomically transition `session` and drain `active_documents` under canonical
        // lock order (`session` -> `active_documents`).
        let (resulting_status, drained_docs) = {
            let mut slot = lock_unpoisoned(&self.session);
            let _ = self.bump_login_generation_locked(&slot);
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
                SessionSlot::Authenticated {
                    handle,
                    user_id,
                    username,
                    role,
                    totp_enrolled,
                    active_device_id,
                    unlocked_vault,
                    ..
                } => {
                    handle.purge_now();
                    if let Some((_, vault_handle)) = unlocked_vault {
                        vault_handle.purge_now();
                    }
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

        self.edit_leases.cancel_all_and_abort_pending_releases();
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
        let passphrase_handle = request.passphrase.map(|pw| op_registry.register_secret(pw));

        let crypto_ws_id = veil_crypto::WorkspaceId::parse(&request.workspace_id)?;
        let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;

        let (session_handle, expected_session_id) =
            self.clone_authenticated_session(&op_registry)?;
        let (device_id, resolved_keypair) = self.resolve_and_unlock_device_keypair(
            &session_handle,
            expected_session_id,
            request.device_id.as_deref(),
            passphrase_handle.as_ref(),
            &op_registry,
        )?;
        if let Some(pw_handle) = passphrase_handle {
            pw_handle.purge_now();
        }

        let check_list_continuity = || -> Result<(), DesktopError> {
            self.ensure_display_capture_protection_for_document_access()?;
            if let Some((ref mgr, initial_epoch)) = initial_display_guard
                && mgr.failure_epoch() != initial_epoch
            {
                return Err(DesktopError::SecurityPolicyViolation(
                    "display capture protection degraded while listing workspace entries"
                        .to_owned(),
                ));
            }
            if !self.is_authenticated_session(expected_session_id) {
                return Err(DesktopError::SessionLocked(
                    "session changed, locked, or logged out while listing workspace entries"
                        .to_owned(),
                ));
            }
            Ok(())
        };

        let dpop_api = self.api_client_for_keypair(&device_id, resolved_keypair.handle());
        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
        check_list_continuity()?;
        let retrieved_res = {
            let mut session_snapshot = session_handle.with_lock(|v| v.clone());
            let res = veil_cli::ephemeral_retrieve_best_available(
                &dpop_api,
                &self.store,
                &session_snapshot,
                self.config.pinned_capability_key_fingerprint.as_deref(),
                &core_ws_id,
                &manifest_res_id,
                &device_id,
                self.now(),
            )
            .await;
            session_snapshot.purge();
            res
        };
        check_list_continuity()?;
        let retrieved = retrieved_res?;

        let access_mode = retrieved.capability_claim.claims.access_mode;
        let current_key_version = retrieved.current_key_version;
        let current_blob_id = retrieved.current_blob_id.clone();
        let wkek_stale = retrieved.is_wkek_stale();
        let wkek_stale_reason = retrieved.wkek_stale_reason.clone();
        let wkek_stale_since = retrieved.wkek_stale_since;
        let caller_can_rotate_wkek = retrieved.caller_can_rotate_wkek();

        // Mount storage & list blobs BEFORE entering the §3.2.3 verification gate so ZERO
        // `.await` occurs while plaintext WKEK is live in RAM.
        check_list_continuity()?;
        let backend_res = self.resolve_mounted_backend_for_listing(&core_ws_id).await;
        check_list_continuity()?;
        let (backend, conflicts) = backend_res?;
        let storage_ws_id = core_ws_id.to_storage_id()?;
        check_list_continuity()?;
        let blobs_res = backend.list_blobs(&storage_ws_id).await;
        check_list_continuity()?;
        let blobs = blobs_res?;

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

        let output_res = crate::verification_adapter::run_verified_epoch_extract(
            self,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &device_id,
            retrieved,
            resolved_keypair.handle(),
            &op_registry,
            Some(backend.as_ref()),
            EpochVerificationMode::ReadOnlyUnwrap,
            true,
            check_list_continuity,
            |unlocked| {
                let authority_seq = unlocked.latest_authority().map(|s| s.authority_seq);
                let manifest_handle = unlocked.manifest_handle.as_ref().ok_or_else(|| {
                    DesktopError::Config(
                        "decrypted workspace manifest unavailable for workspace listing".to_owned(),
                    )
                })?;
                let dto = manifest_handle.with_lock(|m: &mut WorkspaceManifest| {
                    let mut indexed_blobs = BTreeSet::new();
                    indexed_blobs.insert(current_blob_id.clone());

                    let mut entries = Vec::with_capacity(m.entries.len());
                    for (vpath, opaque_name) in &m.entries {
                        let blob_str = opaque_name.as_str().to_owned();
                        indexed_blobs.insert(blob_str.clone());
                        let resource_id = m
                            .custom_attributes
                            .get(&manifest_resource_attr_key(vpath))
                            .cloned();
                        let conflict_blobs =
                            conflict_map.get(&blob_str).cloned().unwrap_or_default();

                        let (size_bytes, hydration, sync_status) = match blob_map.get(&blob_str) {
                            Some(meta) => {
                                let hydration_label = match meta.hydration {
                                    BlobHydrationState::Hydrated => "hydrated",
                                    BlobHydrationState::DehydratedPlaceholder => {
                                        "dehydrated_placeholder"
                                    }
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
                        .filter(|id| {
                            !indexed_blobs.contains(*id) && !conflict_blob_ids.contains(*id)
                        })
                        .cloned()
                        .collect();

                    WorkspaceEntriesDto {
                        workspace_id: core_ws_id.as_str().to_owned(),
                        display_name: m.display_name.clone(),
                        manifest_revision: m.revision,
                        manifest_blob_id: current_blob_id.clone(),
                        access_mode,
                        entries,
                        folders: m.folders.iter().cloned().collect(),
                        unindexed_blobs,
                        wk_version: current_key_version,
                        wkek_stale,
                        wkek_stale_reason: wkek_stale_reason.clone(),
                        wkek_stale_since,
                        caller_can_rotate_wkek,
                        authority_seq,
                        security_alert_code: None,
                    }
                });
                Ok(dto)
            },
        )
        .await;
        resolved_keypair.release_if_ephemeral();
        let output = output_res?;

        // Final continuity verification after all async I/O.
        check_list_continuity()?;

        tracing::info!(
            workspace_id = %output.workspace_id,
            entry_count = output.entries.len(),
            authority_seq = ?output.authority_seq,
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
        self.open_document_session_with_mode_and_expected_session(request, requested_mode, None)
            .await
    }

    /// Variant of [`Self::open_document_session_with_mode`] pinned to an optional
    /// `required_session_id`, failing closed with [`DesktopError::SessionLocked`] if the active
    /// desktop session changed before or during the live server capability check (`M-2`).
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn open_document_session_with_mode_and_expected_session(
        &self,
        request: OpenDocumentSessionRequest,
        requested_mode: Option<CapabilityAccessMode>,
        required_session_id: Option<Uuid>,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;
        self.ensure_sandbox_allowed()?;
        let initial_display_guard = self.current_display_protection_manager_and_epoch()?;

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let passphrase_handle = request.passphrase.map(|pw| op_registry.register_secret(pw));

        let crypto_ws_id = veil_crypto::WorkspaceId::parse(&request.workspace_id)?;
        let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
        let resource_id = ResourceId::new(&request.resource_id)?;
        if is_workspace_manifest_resource_id(resource_id.as_str()) {
            return Err(DesktopError::InvalidInput(format!(
                "resource_id `{}` is reserved for workspace manifests",
                resource_id.as_str()
            )));
        }

        let (
            session_handle,
            expected_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
        ) = self.clone_authenticated_session_with_epochs(&op_registry)?;
        if let Some(req_sid) = required_session_id
            && expected_session_id != req_sid
        {
            return Err(DesktopError::SessionLocked(
                "active desktop session changed before opening document".to_owned(),
            ));
        }
        let (device_id, resolved_keypair) = self.resolve_and_unlock_device_keypair(
            &session_handle,
            expected_session_id,
            request.device_id.as_deref(),
            passphrase_handle.as_ref(),
            &op_registry,
        )?;
        if let Some(pw_handle) = passphrase_handle {
            pw_handle.purge_now();
        }

        let effective_requested_mode = if request.read_only {
            Some(CapabilityAccessMode::ViewOnly)
        } else {
            requested_mode
        };
        let dpop_api = self.api_client_for_keypair(&device_id, resolved_keypair.handle());
        let retrieved = {
            let session_snapshot = session_handle.with_lock(|v| v.clone());
            let res = match effective_requested_mode {
                Some(mode) => {
                    ephemeral_retrieve_verified(
                        &dpop_api,
                        &self.store,
                        &session_snapshot,
                        self.config.pinned_capability_key_fingerprint.as_deref(),
                        &core_ws_id,
                        &resource_id,
                        &device_id,
                        Some(mode),
                        self.now(),
                    )
                    .await
                }
                None => {
                    veil_cli::ephemeral_retrieve_best_available(
                        &dpop_api,
                        &self.store,
                        &session_snapshot,
                        self.config.pinned_capability_key_fingerprint.as_deref(),
                        &core_ws_id,
                        &resource_id,
                        &device_id,
                        self.now(),
                    )
                    .await
                }
            };
            drop(session_snapshot);
            if !self.is_authenticated_session(expected_session_id)
                || resolved_keypair.handle().is_purged()
            {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked, logged out, or switched during document open"
                        .to_owned(),
                ));
            }
            res?
        };

        if let Some(required) = effective_requested_mode
            && retrieved.capability_claim.claims.access_mode != required
        {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::CapabilityDenied(format!(
                "verified capability access_mode `{}` does not satisfy required `{required}` mode",
                retrieved.capability_claim.claims.access_mode
            )));
        }

        // Verify session continuity BEFORE making any secondary manifest/WKEK network request
        // so lock/logout/account-switch races fail closed immediately with `SessionLocked`.
        if !self.is_authenticated_session(expected_session_id)
            || resolved_keypair.handle().is_purged()
        {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::SessionLocked(
                "desktop session locked, logged out, or switched during document open".to_owned(),
            ));
        }

        let backend_res = self.resolve_mounted_storage_backend(&core_ws_id).await;
        if !self.is_authenticated_session(expected_session_id)
            || resolved_keypair.handle().is_purged()
        {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::SessionLocked(
                "desktop session locked, logged out, or switched during document open".to_owned(),
            ));
        }
        let backend = match backend_res {
            Ok(backend) => backend,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                return Err(err);
            }
        };

        // Fetch encrypted document blob BEFORE unwrapping the document DEK so `dek_handle`
        // is NEVER held live across any storage or network `.await`.
        let storage_ws_id = core_ws_id.to_storage_id()?;
        let blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
        let blob_id = BlobId::new(blob_name.as_str())?;
        let blob_addr = BlobAddress::new(storage_ws_id.clone(), blob_id);

        let blob_obj_res = backend.get_blob(&blob_addr).await;
        if !self.is_authenticated_session(expected_session_id)
            || resolved_keypair.handle().is_purged()
        {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::SessionLocked(
                "desktop session locked, logged out, or switched during document open".to_owned(),
            ));
        }
        let blob_obj = match blob_obj_res {
            Ok(obj) => obj,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::Storage(err));
            }
        };
        let bytes_res = blob_obj.into_bytes_bounded(MAX_DOCUMENT_BLOB_BYTES).await;
        if !self.is_authenticated_session(expected_session_id)
            || resolved_keypair.handle().is_purged()
        {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::SessionLocked(
                "desktop session locked, logged out, or switched during document open".to_owned(),
            ));
        }
        let (ciphertext_bytes, blob_meta) = match bytes_res {
            Ok(pair) => pair,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::Storage(err));
            }
        };

        // ADR-005 §3.5.3: Verify fetched document ciphertext SHA-256, blob_id, monotonic pin,
        // single-step fork detection, writer role, historical signer roster, and Ed25519 signature
        // STRICTLY BEFORE unwrapping DEK or calling `SealedBlob::open`!
        let (doc_commitment_outcome, _) =
            match crate::verification_adapter::verify_fetched_blob_commitment_desktop(
                self,
                &dpop_api,
                &session_handle,
                &core_ws_id,
                &resource_id,
                &ciphertext_bytes,
                &retrieved.current_blob_id,
                blob_meta.id.as_str(),
                &retrieved,
                None,
                None,
                false,
                || {
                    if !self.is_authenticated_session(expected_session_id)
                        || resolved_keypair.handle().is_purged()
                    {
                        return Err(DesktopError::SessionLocked(
                            "desktop session locked, logged out, or switched during document open"
                                .to_owned(),
                        ));
                    }
                    Ok(())
                },
            )
            .await
            {
                Ok(pair) => pair,
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    return Err(err);
                }
            };

        if let Some(doc_pin) = doc_commitment_outcome.verified_commitment_pin {
            if !self.is_authenticated_session(expected_session_id) {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked, logged out, or switched during document open"
                        .to_owned(),
                ));
            }
            let persist_res =
                crate::verification_adapter::persist_resource_commitment_pin_blocking(
                    &self.store,
                    &core_ws_id,
                    resource_id.as_str(),
                    doc_pin,
                    None,
                    self.now(),
                )
                .await;
            if !self.is_authenticated_session(expected_session_id) {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked, logged out, or switched during document open"
                        .to_owned(),
                ));
            }
            if let Err(err) = persist_res {
                resolved_keypair.release_if_ephemeral();
                return Err(err);
            }
        }

        let desktop_unwrapped = match crate::verification_adapter::unwrap_document_dek_desktop(
            self,
            &dpop_api,
            &session_handle,
            backend.as_ref(),
            &op_registry,
            &core_ws_id,
            &resource_id,
            &device_id,
            &retrieved,
            resolved_keypair.handle(),
            EpochVerificationMode::ReadOnlyUnwrap,
            self.config.keystore_memory_lock_policy,
            || {
                if !self.is_authenticated_session(expected_session_id)
                    || resolved_keypair.handle().is_purged()
                {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked, logged out, or switched during document open"
                            .to_owned(),
                    ));
                }
                Ok(())
            },
        )
        .await
        {
            Ok(unwrapped) => unwrapped,
            Err(_err) if resolved_keypair.handle().is_purged() => {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked, logged out, or switched during document open"
                        .to_owned(),
                ));
            }
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                return Err(err);
            }
        };
        let deferred_pin_updates = desktop_unwrapped.deferred_pin_updates;
        let manifest_path_candidates = desktop_unwrapped.manifest_path_candidates;
        let unwrapped = desktop_unwrapped.unwrapped;
        let cipher_suite = unwrapped.cipher_suite;
        let is_workspace_wrapped = unwrapped.mode.is_workspace_wrapped();
        let wrapped_wk_version = unwrapped.mode.wk_version();
        let wrapping_mode_label = unwrapped.mode.as_str().to_owned();

        // 100% synchronous DEK unwrap -> AEAD open -> immediate purge (ZERO `.await` with DEK live).
        let dek_key = PayloadKey::from_secret_buffer(unwrapped.dek)?;
        let dek_handle = op_registry.register_secret(dek_key);
        let sealed = SealedBlob {
            workspace_id: crypto_ws_id.clone(),
            blob_name: blob_name.clone(),
            bytes: ciphertext_bytes,
        };
        let open_res =
            dek_handle.with_lock(|key| sealed.open(key, resource_id.as_str().as_bytes()));
        dek_handle.purge_now();
        scrub_stack_frame();
        let (mut doc_meta, plaintext) = match open_res {
            Ok(pair) => pair,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::from(err));
            }
        };

        if let Some((pin_updates, pin_now)) = deferred_pin_updates {
            if !self.is_authenticated_session(expected_session_id) {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked, logged out, or switched during document open"
                        .to_owned(),
                ));
            }
            let persist_res = crate::verification_adapter::persist_verified_epoch_pins_blocking(
                &self.store,
                &core_ws_id,
                pin_updates,
                true,
                pin_now,
            )
            .await;
            if !self.is_authenticated_session(expected_session_id) {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked, logged out, or switched during document open"
                        .to_owned(),
                ));
            }
            if let Err(err) = persist_res {
                resolved_keypair.release_if_ephemeral();
                return Err(err);
            }
        }

        // Reconcile authoritative `(virtual_path, original_filename)` from WorkspaceManifest so
        // zero-copy renames/moves heal `ActiveDocumentSession`, format detection, wiki link
        // resolution, and subsequent saves' `DocumentMetadata`.
        // When team-pool unwrap already verified & decrypted the manifest in Phase 2, reuse its
        // pre-extracted candidates synchronously without a redundant second manifest download.
        let reconciled_manifest_path = if let Some(candidates) = manifest_path_candidates {
            Ok(candidates.resolve(Some(&doc_meta.virtual_path)))
        } else if self.is_authenticated_session(expected_session_id)
            && !resolved_keypair.handle().is_purged()
        {
            crate::editor_io::resolve_authoritative_manifest_path_for_open(
                self,
                &op_registry,
                &session_handle,
                &core_ws_id,
                &storage_ws_id,
                &crypto_ws_id,
                &device_id,
                resolved_keypair.handle(),
                backend.as_ref(),
                &blob_name,
                resource_id.as_str(),
                &doc_meta.virtual_path,
            )
            .await
        } else {
            Err(DesktopError::SessionLocked(
                "desktop session locked, logged out, or switched during document open".to_owned(),
            ))
        };
        let reconciled_path_opt = match reconciled_manifest_path {
            Ok(opt) => opt,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                return Err(err);
            }
        };
        if let Some((live_path, live_filename)) = reconciled_path_opt {
            doc_meta.virtual_path = live_path;
            doc_meta.original_filename = live_filename;
        }

        // Register the decrypted DocumentMetadata and ZeroizingPlaintext inside a
        // dedicated per-document PurgeRegistry owned strictly by Rust state.
        let doc_registry = PurgeRegistry::new();
        let metadata_handle = doc_registry.register_secret(doc_meta);
        let plaintext_handle = doc_registry.register_secret(plaintext);

        let (plaintext_bytes, plaintext_sha256) = match plaintext_handle.with_lock(|pt| {
            let slice = pt.try_as_slice()?;
            let digest = hex::encode(Sha256::digest(slice));
            let len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
            Ok::<(u64, String), DesktopError>((len, digest))
        }) {
            Ok(pair) => pair,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                return Err(err);
            }
        };

        let document_session_id = Uuid::new_v4();
        let claim = &retrieved.capability_claim.claims;
        let opened_at = self.now();
        let mut summary = metadata_handle.with_lock(|meta| OpenDocumentSessionDto {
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
            key_wrapping_mode: Some(wrapping_mode_label),
            wk_version: wrapped_wk_version,
            edit_lease: None,
        });

        let active_doc = ActiveDocumentSession {
            summary: summary.clone(),
            blob_version: blob_meta.version,
            is_workspace_wrapped,
            wrapped_wk_version,
            last_persisted_draft_sha256: None,
            last_persisted_editor_revision: None,
            draft_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            save_commit_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            doc_registry,
            _metadata_handle: metadata_handle,
            _plaintext_handle: plaintext_handle,
        };

        // Re-verify display-capture protection AFTER all `.await` boundaries and
        // decryption, strictly BEFORE acquiring `session -> active_documents`.
        if let Err(err) = self
            .ensure_display_capture_protection_for_document_access()
            .and_then(|()| self.ensure_sandbox_allowed())
        {
            resolved_keypair.release_if_ephemeral();
            let _ = active_doc.purge_and_close();
            drop(active_doc);
            return Err(err);
        }
        let commit_display_guard = match self.current_display_protection_manager_and_epoch() {
            Ok(guard) => guard,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                let _ = active_doc.purge_and_close();
                drop(active_doc);
                return Err(err);
            }
        };

        if let Err(err) = self.commit_opened_document_session(
            expected_session_id,
            &core_ws_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard.as_ref(),
            commit_display_guard.as_ref(),
            active_doc,
        ) {
            resolved_keypair.release_if_ephemeral();
            return Err(err);
        }

        let mut committed_doc_guard = CommittedDocumentSessionGuard::new(
            self,
            document_session_id,
            expected_session_id,
            core_ws_id.clone(),
            resource_id.clone(),
        );

        // Best-effort post-commit advisory edit-lease acquisition (Issue #194).
        // Never blocks open if the lease endpoint is unavailable, or when opening Read-Only /
        // Edit Anyway (`skip_edit_lease: true`). Always fails closed on continuity/display loss
        // or server-confirmed device/session/account revocation or expiry.
        let should_acquire_lease = !request.read_only
            && !request.skip_edit_lease
            && summary.access_mode == CapabilityAccessMode::Editable;
        if should_acquire_lease {
            let verify_open_lease_continuity = || -> Result<(), DesktopError> {
                self.verify_workspace_mutation_continuity(
                    expected_session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                    initial_display_guard.as_ref(),
                )?;
                if let Some((ref mgr, commit_epoch)) = commit_display_guard {
                    mgr.ensure_sensitive_document_access_allowed()?;
                    if mgr.failure_epoch() != commit_epoch {
                        return Err(DesktopError::SecurityPolicyViolation(
                            "display capture protection tripped during document open; failing closed"
                                .to_owned(),
                        ));
                    }
                }
                self.ensure_sandbox_allowed()
            };

            if let Err(err) = verify_open_lease_continuity() {
                resolved_keypair.release_if_ephemeral();
                let _ = self.close_document_session(document_session_id);
                committed_doc_guard.disarm();
                return Err(err);
            }
            if resolved_keypair.handle().is_purged() {
                resolved_keypair.release_if_ephemeral();
                let _ = self.close_document_session(document_session_id);
                committed_doc_guard.disarm();
                return Err(DesktopError::VaultLocked(
                    "device keystore locked or purged during document open".to_owned(),
                ));
            }

            let tok_copy = session_handle.with_lock(|s| {
                if s.is_purged() || s.access_token.is_empty() {
                    None
                } else {
                    Some(s.access_token.clone())
                }
            });
            let Some(tok_copy) = tok_copy else {
                resolved_keypair.release_if_ephemeral();
                let _ = self.close_document_session(document_session_id);
                committed_doc_guard.disarm();
                return Err(DesktopError::SessionLocked(
                    "desktop session purged before edit-lease check".to_owned(),
                ));
            };

            committed_doc_guard.set_lease_in_flight(true);
            let lease_res = tokio::time::timeout(
                crate::edit_lease::OPEN_EDIT_LEASE_TIMEOUT,
                dpop_api.acquire_document_edit_lease(&tok_copy, &core_ws_id, &resource_id, None),
            )
            .await;
            committed_doc_guard
                .set_lease_in_flight(matches!(&lease_res, Ok(Ok(r)) if r.acquired && r.is_self));
            drop(tok_copy);
            resolved_keypair.release_if_ephemeral();

            // Post-`.await` fail-closed continuity & display-protection re-verification across
            // ALL arms (`Ok(Ok)`, `Ok(Err)`, and `Err(_timeout)`).
            if let Err(err) = verify_open_lease_continuity() {
                let _ = self.close_document_session(document_session_id);
                if matches!(&lease_res, Ok(Ok(r)) if r.acquired && r.is_self) {
                    self.spawn_best_effort_release_if_unheld(
                        expected_session_id,
                        core_ws_id.clone(),
                        resource_id.clone(),
                    );
                }
                committed_doc_guard.disarm();
                return Err(err);
            }

            match lease_res {
                Ok(Ok(resp)) => {
                    let lease_dto = crate::edit_lease::DocumentEditLeaseDto::from(resp);
                    let (doc_still_open, live_hb_handles) = {
                        let slot = lock_unpoisoned(&self.session);
                        let mut docs = lock_unpoisoned(&self.active_documents);
                        if let Some(doc) = docs.docs.get_mut(&document_session_id) {
                            doc.summary.edit_lease = Some(lease_dto.clone());
                            let hb = if lease_dto.acquired && lease_dto.is_self {
                                match &*slot {
                                    SessionSlot::Authenticated {
                                        session_id,
                                        handle,
                                        unlocked_vault: Some((dev_id, vault_handle)),
                                        ..
                                    } if *session_id == expected_session_id
                                        && !handle.is_purged()
                                        && !vault_handle.is_purged() =>
                                    {
                                        Some((
                                            handle.clone(),
                                            self.api_client_for_keypair(dev_id, vault_handle),
                                            vault_handle.clone(),
                                        ))
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            (true, hb)
                        } else {
                            (false, None)
                        }
                    };
                    if !doc_still_open {
                        if lease_dto.acquired && lease_dto.is_self {
                            self.spawn_best_effort_release_if_unheld(
                                expected_session_id,
                                core_ws_id.clone(),
                                resource_id.clone(),
                            );
                        }
                        committed_doc_guard.disarm();
                        return Err(DesktopError::DocumentSessionNotFound(document_session_id));
                    }
                    summary.edit_lease = Some(lease_dto);
                    if let Some((live_session_handle, live_dpop_api, live_vault_handle)) =
                        live_hb_handles
                    {
                        let display_protection = lock_unpoisoned(&self.display_protection).clone();
                        let hb_gen = self.edit_leases.start_heartbeat(
                            crate::edit_lease::StartEditLeaseHeartbeatParams {
                                session_id: expected_session_id,
                                document_session_id,
                                workspace_id: core_ws_id.clone(),
                                resource_id: resource_id.clone(),
                                session_handle: live_session_handle,
                                dpop_api: live_dpop_api,
                                vault_handle: live_vault_handle,
                                clock: Arc::clone(&self.clock),
                                display_protection,
                                on_lease_updated: Some(self.make_edit_lease_update_callback()),
                            },
                        );
                        // Post-start TOCTOU check: cancel, release orphaned lease, and fail closed
                        // if continuity degraded or the document was closed/purged mid-start.
                        let continuity_res = verify_open_lease_continuity();
                        let doc_still_live = lock_unpoisoned(&self.active_documents)
                            .docs
                            .contains_key(&document_session_id);
                        if continuity_res.is_err() || !doc_still_live {
                            self.edit_leases
                                .cancel_document_if_generation(document_session_id, hb_gen);
                            let _ = self.close_document_session(document_session_id);
                            self.spawn_best_effort_release_if_unheld(
                                expected_session_id,
                                core_ws_id.clone(),
                                resource_id.clone(),
                            );
                            committed_doc_guard.disarm();
                            continuity_res?;
                            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
                        }
                    }
                }
                Ok(Err(err))
                    if matches!(
                        &err,
                        CliError::Server {
                            status: 401 | 403,
                            code,
                            ..
                        } if code.eq_ignore_ascii_case("DPOP_DEVICE_REVOKED")
                            || code.eq_ignore_ascii_case("DPOP_SESSION_DEVICE_MISMATCH")
                            || code.eq_ignore_ascii_case("SESSION_REVOKED")
                            || code.eq_ignore_ascii_case("SESSION_EXPIRED")
                            || code.eq_ignore_ascii_case("SESSION_INVALID")
                            || code.eq_ignore_ascii_case("ACCOUNT_REVOKED")
                            || code.eq_ignore_ascii_case("ACCOUNT_SUSPENDED")
                            || code.eq_ignore_ascii_case("ACCOUNT_INACTIVE")
                    ) =>
                {
                    let _ = self.close_document_session(document_session_id);
                    committed_doc_guard.disarm();
                    return Err(DesktopError::from(err));
                }
                Ok(Err(err)) => {
                    if !lock_unpoisoned(&self.active_documents)
                        .docs
                        .contains_key(&document_session_id)
                    {
                        committed_doc_guard.disarm();
                        return Err(DesktopError::DocumentSessionNotFound(document_session_id));
                    }
                    tracing::warn!(
                        document_session_id = %document_session_id,
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        error_code = DesktopError::from(err).ipc_code(),
                        "advisory edit-lease check unavailable during document open; continuing without lease"
                    );
                }
                Err(_timeout) => {
                    if !lock_unpoisoned(&self.active_documents)
                        .docs
                        .contains_key(&document_session_id)
                    {
                        committed_doc_guard.disarm();
                        return Err(DesktopError::DocumentSessionNotFound(document_session_id));
                    }
                    tracing::warn!(
                        document_session_id = %document_session_id,
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        "advisory edit-lease check timed out during document open; continuing without lease"
                    );
                }
            }
        } else {
            resolved_keypair.release_if_ephemeral();
        }

        committed_doc_guard.disarm();

        tracing::info!(
            document_session_id = %summary.document_session_id,
            workspace_id = %summary.workspace_id,
            resource_id = %summary.resource_id,
            access_mode = %summary.access_mode,
            "opened verified Rust-side in-memory document session"
        );
        Ok(summary)
    }

    /// Lightweight live `veil-server` `DPoP` capability probe (NO blind-storage blob fetch)
    /// used when `open_document_session_with_mode` encounters `StorageError::NotFound` during
    /// draft restore to distinguish concurrent collaborator blob rotation from authoritative
    /// server revocation/deletion (`H-3`).
    pub(crate) async fn probe_editable_document_blob_id(
        &self,
        expected_session_id: Uuid,
        core_ws_id: &WorkspaceId,
        resource_id: &ResourceId,
        device_id: &DeviceId,
        vault_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
        op_registry: &PurgeRegistry,
    ) -> Result<String, DesktopError> {
        let (session_handle, _, _, _) =
            self.clone_non_expired_authenticated_session(Some(expected_session_id), op_registry)?;
        if vault_handle.is_purged() {
            session_handle.purge_now();
            return Err(DesktopError::VaultLocked(
                "local vault locked before probing live document status".to_owned(),
            ));
        }
        let dpop_api = self.api_client_for_keypair(device_id, vault_handle);
        let session_snapshot = session_handle.with_lock(|v| v.clone());
        let res = ephemeral_retrieve_verified(
            &dpop_api,
            &self.store,
            &session_snapshot,
            self.config.pinned_capability_key_fingerprint.as_deref(),
            core_ws_id,
            resource_id,
            device_id,
            Some(CapabilityAccessMode::Editable),
            self.now(),
        )
        .await;
        drop(session_snapshot);
        session_handle.purge_now();
        let retrieved = res?;
        if retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
            return Err(DesktopError::CapabilityDenied(format!(
                "verified capability access_mode `{}` does not satisfy required `editable` mode",
                retrieved.capability_claim.claims.access_mode
            )));
        }
        Ok(retrieved.current_blob_id)
    }

    /// Atomically verifies exact session continuity (`session_id == expected_session_id`),
    /// strict access-token & capability-claim expiry, unconditional display-protection
    /// purge & failure epoch continuity, and workspace-switch epoch/scope validity, then
    /// inserts `active_doc` in canonical lock order (`session` -> `active_documents`),
    /// deterministically purging rejected or expired buffers from RAM on any failure.
    #[allow(clippy::too_many_arguments)]
    fn commit_opened_document_session(
        &self,
        expected_session_id: Uuid,
        core_ws_id: &WorkspaceId,
        initial_switch_epoch: u64,
        initial_display_purge_epoch: u64,
        initial_display_guard: Option<&(Arc<DisplayProtectionManager>, u64)>,
        commit_display_guard: Option<&(Arc<DisplayProtectionManager>, u64)>,
        active_doc: ActiveDocumentSession,
    ) -> Result<(), DesktopError> {
        let document_session_id = active_doc.summary.document_session_id;
        let commit_now = self.now();
        let mut expired_drained: Option<Vec<ActiveDocumentSession>> = None;
        let rejection: Option<(ActiveDocumentSession, DesktopError)> = {
            let mut slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Authenticated {
                    session_id,
                    access_expires_at,
                    ..
                } if *session_id == expected_session_id => {
                    if commit_now >= *access_expires_at {
                        expired_drained = Some(self.transition_expired_session_locked(&mut slot));
                        Some((
                            active_doc,
                            DesktopError::SessionLocked(
                                "desktop session access token expired while opening document; buffers purged"
                                    .to_owned(),
                            ),
                        ))
                    } else if commit_now >= active_doc.summary.claim_expires_at {
                        Some((
                            active_doc,
                            DesktopError::CapabilityDenied(
                                "document capability claim expired before commit; buffers purged"
                                    .to_owned(),
                            ),
                        ))
                    } else {
                        let mut docs_state = lock_unpoisoned(&self.active_documents);
                        let display_purge_unchanged = docs_state.display_protection_purge_epoch
                            == initial_display_purge_epoch;
                        let initial_failure_epoch_unchanged = initial_display_guard
                            .is_none_or(|(mgr, initial_epoch)| {
                                mgr.failure_epoch() == *initial_epoch
                            });
                        let commit_failure_epoch_unchanged = commit_display_guard
                            .is_none_or(|(mgr, commit_epoch)| {
                                mgr.failure_epoch() == *commit_epoch
                            });
                        let workspace_still_valid = docs_state.workspace_switch_epoch
                            == initial_switch_epoch
                            || docs_state.active_workspace_scope.as_deref()
                                == Some(core_ws_id.as_str());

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
                    }
                }
                _ => Some((
                    active_doc,
                    DesktopError::SessionLocked(
                        "session changed, locked, or logged out while opening document; buffers purged"
                            .to_owned(),
                    ),
                )),
            }
        };

        if let Some(drained) = expired_drained {
            self.finalize_expired_session_purge(drained);
        }
        if let Some((rejected_doc, err)) = rejection {
            let _ = rejected_doc.purge_and_close();
            drop(rejected_doc);
            return Err(err);
        }
        Ok(())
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

    /// Lists direct document-scoped role grants and inherited workspace-wide members
    /// (`list_document_access`).
    ///
    /// Requires an active authenticated session with a fresh TOTP step-up assertion and
    /// enforces `expected_session_id` continuity before and after every `.await`.
    pub async fn list_document_access(
        &self,
        request: ListDocumentAccessRequest,
    ) -> Result<DocumentAccessListDto, DesktopError> {
        let core_ws_id = WorkspaceId::new(&request.workspace_id)?;
        let resource_id = validate_shareable_resource_id(&request.resource_id)?;

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let (session_handle, expected_session_id) =
            self.clone_authenticated_session_with_step_up(&op_registry, 0)?;

        self.ensure_sharing_session_continuity(expected_session_id, "listing document access")?;
        let dpop_api = self
            .require_dpop_or_legacy_api_client(expected_session_id)
            .await?;
        self.ensure_sharing_session_continuity(expected_session_id, "listing document access")?;
        let roles_res = {
            let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
            let res = dpop_api
                .list_workspace_roles(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &core_ws_id,
                    false,
                )
                .await;
            session_snapshot.purge();
            res
        };
        self.ensure_sharing_session_continuity(expected_session_id, "listing document access")?;
        let roles_resp = roles_res.map_err(map_dpop_missing_to_vault_locked)?;

        let mut document_grants = Vec::new();
        let mut workspace_members = Vec::new();
        for assignment in &roles_resp.roles {
            if assignment.revoked_at.is_some() {
                continue;
            }
            if assignment.resource_id.as_deref() == Some(resource_id.as_str()) {
                document_grants.push(to_access_grant_dto(assignment));
            } else if assignment.resource_id.is_none() {
                workspace_members.push(to_access_grant_dto(assignment));
            }
        }

        Ok(DocumentAccessListDto {
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            document_grants,
            workspace_members,
        })
    }

    /// Shares a restricted document with another user strictly via Rust-side zero-knowledge
    /// key wrapping (`share_document_with_user`).
    ///
    /// Security invariants:
    /// - Validates `role` is `"viewer"` or `"editor"` and rejects workspace manifest IDs.
    /// - Requires an authenticated session, fresh TOTP step-up assertion with a minimum
    ///   remaining margin (`> 15s`) before role mutations, and an unlocked RAM-only local
    ///   vault (`unlocked_vault` via `resolve_and_unlock_device_keypair`).
    /// - Enforces `expected_session_id` continuity before and after every `.await`.
    /// - Fails closed on team-pool (`workspace_wrapped_dek`) resources before mutating roles.
    /// - Handles `veil-server`'s non-admin `ensure_target_in_workspace` check and Daybreak #179
    ///   RBAC hierarchy by pre-assigning the resource-scoped role when the recipient holds no
    ///   active role covering *this* document (workspace-wide or direct on `resource_id`),
    ///   deferring role assignment/updates after `POST /share` strictly for existing
    ///   document/workspace members, skipping redundant or Daybreak #179-forbidden Step 4e role
    ///   writes when the recipient already holds a workspace-level role `>= normalized_role` (or
    ///   is an Owner when called by a non-owner Workspace Admin), and surfacing
    ///   [`DesktopError::SharePartialFailure`] if Step 4e fails after Step 4d persists envelopes.
    /// - Paginates `GET /devices/public-keys` up to a strict page bound (failing closed on
    ///   truncation or non-advancing cursors) and pins local AEAD keystores via
    ///   [`verify_server_device_against_local_keystore`] when self-sharing.
    /// - Unwraps the active DEK strictly into swap-pinned [`veil_crypto::SecretBuffer`] using
    ///   `self.config.keystore_memory_lock_policy` registered in `op_registry`, wraps one fresh
    ///   hybrid PQ (`x25519-mlkem768`) or classical (`x25519`) envelope per active recipient
    ///   device, and immediately zeroizes the DEK on every code path before any subsequent `.await`.
    #[allow(clippy::too_many_lines)]
    pub async fn share_document_with_user(
        &self,
        request: ShareDocumentWithUserRequest,
    ) -> Result<ShareDocumentResponseDto, DesktopError> {
        // Phase 1: Validate inputs fail-closed before touching vault or network.
        let core_ws_id = WorkspaceId::new(&request.workspace_id)?;
        let resource_id = validate_shareable_resource_id(&request.resource_id)?;
        let recipient_user_id = UserId::new(request.recipient_user_id.trim())?;
        let normalized_role = parse_share_role(&request.role)?;

        // Phase 2: Require authenticated session, fresh TOTP step-up (> 15s remaining),
        // and unlocked RAM vault.
        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let (session_handle, expected_session_id) = self.clone_authenticated_session_with_step_up(
            &op_registry,
            SHARE_MIN_STEP_UP_REMAINING_SECS,
        )?;
        let (caller_user_id, caller_account_role) = session_handle.with_lock(|session| {
            if session.is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while sharing document".to_owned(),
                ));
            }
            Ok((session.user_id.clone(), session.role.clone()))
        })?;
        let (device_id, resolved_keypair) = self.resolve_and_unlock_device_keypair(
            &session_handle,
            expected_session_id,
            request.device_id.as_deref(),
            None,
            &op_registry,
        )?;
        let dpop_api = self.api_client_for_keypair(&device_id, resolved_keypair.handle());

        // Phase 2b (`spawn_blocking`): Load local v2 workspace state & IdentityPinStore snapshot
        // and verify WorkspaceAuthorityStatement chain + server-independent StrictPqHybrid posture
        // STRICTLY BEFORE mutating any server role binding or unwrapping DEK!
        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let load_pins_res = crate::verification_adapter::load_workspace_and_identity_pins_blocking(
            &self.store,
            &core_ws_id,
        )
        .await;
        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let (local_ws, mut identity_pins) = load_pins_res?;
        let local_has_any_signed_pin = local_ws
            .as_ref()
            .is_some_and(|w| w.security_pin.has_any_signed_pin());

        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let auth_res = {
            let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
            let res = fetch_and_verify_workspace_authority(
                &dpop_api,
                &session_snapshot,
                &core_ws_id,
                local_ws.as_ref(),
            )
            .await;
            session_snapshot.purge();
            res
        };
        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let (verified_authority, authority_returned_403) = match auth_res {
            Ok(chain) => (Some(chain), false),
            // 403 authority-stripping guard: tentatively tolerate 403 ONLY when caller has no
            // local signed pin (potentially an external share-only collaborator). Verified against
            // `caller_workspace_role` below before unwrapping or posting any envelopes.
            Err(VerificationGateError::Cli(CliError::Server { status: 403, .. }))
                if !local_has_any_signed_pin =>
            {
                (None, true)
            }
            Err(err) => return Err(DesktopError::from(err)),
        };

        let recipient_auth_rpk = verified_authority
            .as_ref()
            .and_then(|a| a.member_root_pk(recipient_user_id.as_str()).transpose())
            .transpose()?;

        // Determine server-independent `require_pq` strictly from cryptographically verified
        // `WkekEpochCommitment.wrap_posture` (NEVER trusting unverified DTOs or swallowing 404).
        let mut require_pq = local_ws.as_ref().is_some_and(|w| {
            w.security_pin.last_wkek_wrap_posture.as_deref() == Some("strict_pq_hybrid")
        });
        if let Some(ref auth_chain) = verified_authority
            && !auth_chain.statements.is_empty()
        {
            let verified_comm =
                crate::verification_adapter::verify_workspace_wkek_commitment_for_share(
                    &dpop_api,
                    &session_handle,
                    &core_ws_id,
                    auth_chain,
                    local_ws.as_ref(),
                    &mut identity_pins,
                    self.now(),
                    || {
                        self.ensure_sharing_session_continuity(
                            expected_session_id,
                            "sharing document",
                        )
                    },
                )
                .await?;
            if verified_comm.wrap_posture.is_strict_pq_hybrid() {
                require_pq = true;
            }
        }

        // Phase 3: Inspect current workspace roles & retrieve caller's DEK envelope BEFORE
        // mutating any server role binding.
        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let existing_roles_res = {
            let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
            let res = dpop_api
                .list_workspace_roles(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &core_ws_id,
                    false,
                )
                .await;
            session_snapshot.purge();
            res
        };
        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let existing_roles = existing_roles_res?;

        let prior_resource_role = existing_roles
            .roles
            .iter()
            .filter(|r| {
                r.revoked_at.is_none()
                    && r.resource_id.as_deref() == Some(resource_id.as_str())
                    && r.user_id == recipient_user_id.as_str()
            })
            .max_by_key(|r| workspace_role_rank(&r.role))
            .map(|r| r.role.clone());
        let recipient_workspace_role = existing_roles
            .roles
            .iter()
            .filter(|r| {
                r.revoked_at.is_none()
                    && r.resource_id.is_none()
                    && r.user_id == recipient_user_id.as_str()
            })
            .max_by_key(|r| workspace_role_rank(&r.role))
            .map(|r| r.role.clone());
        let caller_workspace_role = existing_roles
            .roles
            .iter()
            .filter(|r| {
                r.revoked_at.is_none() && r.resource_id.is_none() && r.user_id == caller_user_id
            })
            .max_by_key(|r| workspace_role_rank(&r.role))
            .map(|r| r.role.clone());

        if authority_returned_403 && caller_workspace_role.is_some() {
            return Err(DesktopError::security_verification(
                veil_cli::ERR_WORKSPACE_AUTHORITY_INVALID,
                "server refused workspace authority verification (HTTP 403) for an active workspace member; refusing to share without verified workspace authority"
                    .to_owned(),
            ));
        }

        let has_workspace_wide_role = recipient_workspace_role.is_some();
        let has_role_covering_this_doc = has_workspace_wide_role || prior_resource_role.is_some();
        let normalized_role_rank = workspace_role_rank(normalized_role);
        let recipient_workspace_role_rank = recipient_workspace_role
            .as_deref()
            .map_or(0, workspace_role_rank);
        let caller_is_owner_or_global_admin = caller_account_role.eq_ignore_ascii_case("admin")
            || caller_workspace_role
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("owner"));
        let target_is_owner = recipient_workspace_role
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("owner"))
            || prior_resource_role
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("owner"));
        let skip_post_share_role_write = recipient_workspace_role_rank >= normalized_role_rank
            || (!caller_is_owner_or_global_admin && target_is_owner);

        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let retrieved_res = {
            let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
            let res = ephemeral_retrieve_verified(
                &dpop_api,
                &self.store,
                &session_snapshot,
                self.config.pinned_capability_key_fingerprint.as_deref(),
                &core_ws_id,
                &resource_id,
                &device_id,
                None,
                self.now(),
            )
            .await;
            session_snapshot.purge();
            res
        };
        self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
        let retrieved = retrieved_res?;
        if resolved_keypair.handle().is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while sharing document".to_owned(),
            ));
        }

        if retrieved.workspace_wrapped_dek.is_some() {
            return Err(DesktopError::Conflict(
                "this document uses workspace-wide team access; manage workspace members instead of per-document sharing".to_owned(),
            ));
        }

        let key_version = retrieved.current_key_version;
        let caller_env =
            find_active_device_envelope(&retrieved.envelopes, device_id.as_str(), key_version)?;

        // Phase 4: Re-verify step-up expiry margin (> 15s) right before Step 4a so step-up
        // does not expire mid-share between role mutation, POST /share, and rollback.
        self.ensure_sharing_step_up_margin(
            expected_session_id,
            SHARE_MIN_STEP_UP_REMAINING_SECS,
            "sharing document",
        )?;

        // Scoped role assignment + wrap + share with guaranteed rollback on any downstream
        // failure ONLY when the recipient held no prior role covering *this* document
        // (`!has_role_covering_this_doc`, covering brand-new and cross-document-only users).
        let mut role_newly_granted = false;

        // Step 4a: Pre-assign the resource-scoped role on `resource_id` whenever the recipient
        // does not yet hold a workspace-wide role or prior direct role on *this* document.
        if !has_role_covering_this_doc {
            self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
            let assign_res = {
                let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
                let res = dpop_api
                    .assign_resource_role(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &core_ws_id,
                        &resource_id,
                        &recipient_user_id,
                        normalized_role,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
            assign_res?;
            role_newly_granted = true;
        }

        let share_outcome: Result<(u64, usize, usize), DesktopError> = async {
            // Step 4b: Paginate `GET /devices/public-keys` with signed roster delta, strictly
            // verifying recipient user_id binding, device_id syntax, duplicate active device
            // rejection, signed `DeviceRosterStatement` + `IdentityPinStore` (anchored to
            // `WorkspaceAuthorityStatement` over blind TOFU), local AEAD keystore pinning
            // (offloaded to `spawn_blocking` when self-sharing), and `StrictPqHybrid` BEFORE
            // unwrapping the document DEK.
            let since_seq = identity_pins
                .get_pin(dpop_api.base_url(), &recipient_user_id)
                .map_err(|err| {
                    crate::verification_adapter::sanitize_local_store_error(
                        err,
                        "identity pin store",
                    )
                })?
                .and_then(|p| {
                    (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq)
                });

            let mut aggregated_devices = Vec::new();
            let mut root_identity = None;
            let mut roster_statement = None;
            let mut roster_statements = Vec::new();
            let mut current_offset = 0u64;
            for page_idx in 0..MAX_RECIPIENT_DEVICE_KEY_PAGES {
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                let page_offset = (page_idx > 0).then_some(current_offset);
                let page_since = (page_idx == 0).then_some(since_seq).flatten();
                let page_res = {
                    let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
                    let res = dpop_api
                        .get_user_device_public_keys_with_roster_page(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &recipient_user_id,
                            Some(&core_ws_id),
                            Some(&resource_id),
                            Some(&device_id),
                            None,
                            page_offset,
                            page_since,
                        )
                        .await;
                    session_snapshot.purge();
                    res
                };
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                let page = page_res?;
                if page.user_id != recipient_user_id.as_str() {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "key directory returned device keys for unexpected user `{}` while sharing with `{recipient_user_id}`",
                        page.user_id
                    )));
                }
                if page_idx == 0 {
                    root_identity = page.root_identity;
                    roster_statement = page.roster_statement;
                    roster_statements = page.roster_statements;
                }
                aggregated_devices.extend(page.devices);

                let is_truncated = page.truncated == Some(true);
                match (is_truncated, page.next_offset) {
                    (false, None) => break,
                    (true, None) => {
                        return Err(DesktopError::SecurityPolicyViolation(format!(
                            "key directory truncated device keys for `{recipient_user_id}` without providing next_offset"
                        )));
                    }
                    (_, Some(next)) => {
                        if next <= current_offset {
                            return Err(DesktopError::SecurityPolicyViolation(format!(
                                "key directory returned non-advancing pagination offset `{next}` (current `{current_offset}`) for `{recipient_user_id}`"
                            )));
                        }
                        if page_idx + 1 >= MAX_RECIPIENT_DEVICE_KEY_PAGES {
                            return Err(DesktopError::SecurityPolicyViolation(format!(
                                "key directory for `{recipient_user_id}` exceeded bounded pagination limit ({MAX_RECIPIENT_DEVICE_KEY_PAGES} pages)"
                            )));
                        }
                        current_offset = next;
                    }
                }
            }

            // Preserve explicit duplicate active device_id & user_id mismatch checks before roster check.
            let mut seen_active_ids = BTreeSet::new();
            for dev in &aggregated_devices {
                if dev.status != "active" {
                    continue;
                }
                if dev.user_id != recipient_user_id.as_str() {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "device `{}` in key directory belongs to unexpected user `{}` instead of `{recipient_user_id}`",
                        dev.device_id, dev.user_id
                    )));
                }
                let validated_dev_id = DeviceId::new(&dev.device_id)?;
                if !seen_active_ids.insert(validated_dev_id.as_str().to_owned()) {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "key directory returned duplicate active device `{}` for recipient `{recipient_user_id}`",
                        validated_dev_id.as_str()
                    )));
                }
            }

            // Offload signed roster + optional self local-keystore verification to `spawn_blocking`.
            let share_now = self.now();
            self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
            let (verified_recipient_devices, updated_pins) = {
                let store_for_task = self.store.clone();
                let server_url = dpop_api.base_url().to_owned();
                let target_uid = recipient_user_id.clone();
                let dev_for_task = device_id.clone();
                let is_self_share = recipient_user_id.as_str() == caller_user_id;
                let mut pins_for_task = identity_pins;
                let verify_res = tokio::task::spawn_blocking(move || {
                    let views: Vec<DirectoryDeviceView<'_>> = aggregated_devices
                        .iter()
                        .map(DirectoryDeviceView::from)
                        .collect();
                    let local_check = is_self_share.then_some((&store_for_task, &dev_for_task));
                    let res = verify_recipient_devices_against_roster(
                        &server_url,
                        &target_uid,
                        &views,
                        root_identity.as_ref(),
                        roster_statement.as_ref(),
                        &roster_statements,
                        recipient_auth_rpk.as_ref(),
                        &mut pins_for_task,
                        local_check,
                        false,
                        share_now,
                    );
                    let (devices, _) = res
                        .map_err(crate::workspace_keys::sanitize_caller_device_verification_error)?;
                    if require_pq && devices.iter().any(|d| !d.pubkey.is_hybrid()) {
                        return Err(DesktopError::security_verification(
                            veil_cli::ERR_PQ_HYBRID_KEM_REQUIRED,
                            format!(
                                "workspace requires post-quantum hybrid device keys; recipient `{target_uid}` has an active legacy device"
                            ),
                        ));
                    }
                    Ok::<_, DesktopError>((devices, pins_for_task))
                })
                .await;
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                verify_res.map_err(|_| {
                    DesktopError::Runtime("recipient device roster verification task failed".to_owned())
                })??
            };
            identity_pins = updated_pins;

            if verified_recipient_devices.is_empty() {
                return Err(DesktopError::InvalidInput(format!(
                    "recipient `{recipient_user_id}` has no active enrolled devices; ask them to sign in and enroll a device first"
                )));
            }

            // Persist verified identity & authority pins via `spawn_blocking` BEFORE unwrapping DEK!
            if identity_pins.is_dirty() {
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                let save_res = crate::verification_adapter::save_identity_pins_blocking(
                    &self.store,
                    identity_pins,
                )
                .await;
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                save_res?;
            }
            if let Some(ref auth) = verified_authority
                && !auth.statements.is_empty()
            {
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                let store_for_task = self.store.clone();
                let ws_for_task = core_ws_id.clone();
                let auth_for_task = auth.clone();
                let auth_save_res = tokio::task::spawn_blocking(move || {
                    let ws_store = WorkspaceStateStore::from_session_store(&store_for_task);
                    ws_store
                        .update_security_pin(&ws_for_task, None, share_now, |pin| {
                            update_authority_pin_fields(pin, &auth_for_task);
                            Ok(())
                        })
                        .map_err(|err| {
                            crate::verification_adapter::sanitize_local_store_error(
                                err,
                                "workspace security state",
                            )
                        })
                })
                .await;
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                auth_save_res.map_err(|_| {
                    DesktopError::Runtime("workspace authority pin save task failed".to_owned())
                })??;
            }

            let pq_protected_devices = verified_recipient_devices
                .iter()
                .filter(|d| d.pubkey.is_hybrid())
                .count();
            let classical_devices = verified_recipient_devices.len().saturating_sub(pq_protected_devices);

            // Step 4c: Unwrap active DEK into swap-pinned RAM using the configured memory-lock
            // policy, wrap per-device envelopes strictly from verified signed roster entries,
            // and immediately zeroize DEK on every path before any subsequent `.await`.
            self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
            if resolved_keypair.handle().is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while sharing document".to_owned(),
                ));
            }

            let lock_policy = self.config.keystore_memory_lock_policy;
            let (dek_buf, payload_cipher) = resolved_keypair.handle().with_lock(|kp| {
                if kp.is_purged() {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while sharing document".to_owned(),
                    ));
                }
                unwrap_file_dek_from_server(
                    caller_env,
                    kp,
                    core_ws_id.as_str(),
                    resource_id.as_str(),
                    device_id.as_str(),
                    key_version,
                    lock_policy,
                )
                .map_err(DesktopError::from)
            })?;
            let dek_handle = op_registry.register_secret(dek_buf);

            let wrap_res: Result<Vec<WrappedEnvelopeInputDto>, DesktopError> = (|| {
                let mut envelopes = Vec::with_capacity(verified_recipient_devices.len());
                for rec_dev in &verified_recipient_devices {
                    let wrapped = dek_handle.with_lock(|dek| {
                        wrap_file_dek_for_server(
                            dek,
                            core_ws_id.as_str(),
                            resource_id.as_str(),
                            recipient_user_id.as_str(),
                            &rec_dev.device_id,
                            payload_cipher,
                            key_version,
                            &rec_dev.pubkey,
                            require_pq,
                        )
                        .map_err(DesktopError::from)
                    })?;
                    envelopes.push(wrapped);
                }
                Ok(envelopes)
            })();
            dek_handle.purge_now();
            scrub_stack_frame();
            let wrapped_envelopes = wrap_res?;

            // Step 4d: Publish wrapped envelopes via `POST /share`. Handle
            // `ENVELOPE_VERSION_CONFLICT` idempotently per device (e.g. role upgrade), while
            // failing closed on `ENVELOPE_REVOKED_AT_VERSION` or any other server error.
            self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
            let batch_res = {
                let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
                let res = dpop_api
                    .share_resource_envelopes(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &core_ws_id,
                        &resource_id,
                        &device_id,
                        &wrapped_envelopes,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;

            let shared_envelopes = match batch_res {
                Ok(resp) => resp.shared_envelopes,
                Err(CliError::Server {
                    status: 409,
                    ref code,
                    ..
                }) if code == "ENVELOPE_VERSION_CONFLICT" => {
                    let mut total = 0u64;
                    for env in &wrapped_envelopes {
                        self.ensure_sharing_session_continuity(
                            expected_session_id,
                            "sharing document",
                        )?;
                        let single_res = {
                            let mut session_snapshot =
                                snapshot_session_for_sharing(&session_handle)?;
                            let res = dpop_api
                                .share_resource_envelopes(
                                    &session_snapshot.access_token,
                                    session_snapshot.step_up_token.as_ref(),
                                    &core_ws_id,
                                    &resource_id,
                                    &device_id,
                                    std::slice::from_ref(env),
                                )
                                .await;
                            session_snapshot.purge();
                            res
                        };
                        self.ensure_sharing_session_continuity(
                            expected_session_id,
                            "sharing document",
                        )?;
                        match single_res {
                            Ok(resp) => {
                                total = total.saturating_add(resp.shared_envelopes);
                            }
                            Err(CliError::Server {
                                status: 409,
                                ref code,
                                ..
                            }) if code == "ENVELOPE_VERSION_CONFLICT" => {}
                            Err(err) => return Err(DesktopError::from(err)),
                        }
                    }
                    total
                }
                Err(err) => return Err(DesktopError::from(err)),
            };

            // Step 4e: Assign or update direct resource-scoped role strictly AFTER `POST /share`
            // succeeds whenever Step 4a was skipped AND the recipient does not already hold an
            // equal-or-higher workspace-level role (or Owner status against a non-owner Admin).
            // Never triggers rollback on failure so pre-existing envelopes remain intact; instead
            // surfaces a distinct `SharePartialFailure` so the UI refreshes access state.
            if !role_newly_granted
                && !skip_post_share_role_write
                && prior_resource_role.as_deref() != Some(normalized_role)
            {
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                let assign_res = {
                    let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
                    let res = dpop_api
                        .assign_resource_role(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &resource_id,
                            &recipient_user_id,
                            normalized_role,
                        )
                        .await;
                    session_snapshot.purge();
                    res
                };
                self.ensure_sharing_session_continuity(expected_session_id, "sharing document")?;
                if let Err(assign_err) = assign_res {
                    let underlying = DesktopError::from(assign_err);
                    if matches!(
                        &underlying,
                        DesktopError::Server { status: 401, .. }
                    ) || matches!(
                        &underlying,
                        DesktopError::Server { code, .. }
                            if matches!(
                                code.as_str(),
                                "SESSION_EXPIRED"
                                    | "SESSION_REVOKED"
                                    | "SESSION_INVALID"
                                    | "ACCOUNT_SUSPENDED"
                                    | "ACCOUNT_REVOKED"
                            )
                    ) {
                        return Err(underlying);
                    }
                    return Err(DesktopError::SharePartialFailure(format!(
                        "encrypted access was updated for `{recipient_user_id}`, but saving the `{normalized_role}` permission failed ({}); refresh the access list and retry",
                        underlying.ipc_code()
                    )));
                }
            }

            Ok((shared_envelopes, pq_protected_devices, classical_devices))
        }
        .await;

        let (shared_envelopes, pq_protected_devices, classical_devices) = match share_outcome {
            Ok(summary) => {
                resolved_keypair.release_if_ephemeral();
                summary
            }
            Err(err) => {
                if role_newly_granted && self.is_authenticated_session(expected_session_id) {
                    if let Ok(mut rollback_session) = snapshot_session_for_sharing(&session_handle)
                    {
                        let rollback_res = dpop_api
                            .revoke_workspace_role(
                                &rollback_session.access_token,
                                rollback_session.step_up_token.as_ref(),
                                &core_ws_id,
                                &recipient_user_id,
                                Some(&resource_id),
                            )
                            .await;
                        rollback_session.purge();
                        if let Err(rollback_err) = rollback_res {
                            tracing::warn!(
                                workspace_id = %core_ws_id,
                                resource_id = %resource_id,
                                recipient_user_id = %recipient_user_id,
                                error_code = %DesktopError::from(rollback_err).ipc_code(),
                                "failed to roll back newly created resource-scoped role after share failure"
                            );
                        }
                    }
                }
                resolved_keypair.release_if_ephemeral();
                return Err(err);
            }
        };

        tracing::info!(
            workspace_id = %core_ws_id,
            resource_id = %resource_id,
            recipient_user_id = %recipient_user_id,
            role = normalized_role,
            key_version = key_version,
            shared_envelopes = shared_envelopes,
            pq_protected_devices = pq_protected_devices,
            classical_devices = classical_devices,
            "completed zero-knowledge document share"
        );

        Ok(ShareDocumentResponseDto {
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            recipient_user_id: recipient_user_id.as_str().to_owned(),
            role: normalized_role.to_owned(),
            key_version,
            shared_envelopes,
            pq_protected_devices,
            classical_devices,
        })
    }

    /// Revokes a user's direct document-scoped role and cascade-revokes their active
    /// envelopes for this document, then inspects workspace-wide roles to report whether
    /// inherited workspace access still applies (`revoke_document_access`).
    pub async fn revoke_document_access(
        &self,
        request: RevokeDocumentAccessRequest,
    ) -> Result<RevokeDocumentAccessResponseDto, DesktopError> {
        let core_ws_id = WorkspaceId::new(&request.workspace_id)?;
        let resource_id = validate_shareable_resource_id(&request.resource_id)?;
        let recipient_user_id = UserId::new(request.recipient_user_id.trim())?;

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let (session_handle, expected_session_id) =
            self.clone_authenticated_session_with_step_up(&op_registry, 0)?;

        self.ensure_sharing_session_continuity(expected_session_id, "revoking document access")?;
        let dpop_api = self
            .require_dpop_or_legacy_api_client(expected_session_id)
            .await?;
        self.ensure_sharing_session_continuity(expected_session_id, "revoking document access")?;
        let revoke_res = {
            let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
            let res = dpop_api
                .revoke_workspace_role(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &core_ws_id,
                    &recipient_user_id,
                    Some(&resource_id),
                )
                .await;
            session_snapshot.purge();
            res
        };
        self.ensure_sharing_session_continuity(expected_session_id, "revoking document access")?;
        let revoke_resp = revoke_res.map_err(map_dpop_missing_to_vault_locked)?;

        let roles_res = {
            let mut session_snapshot = snapshot_session_for_sharing(&session_handle)?;
            let res = dpop_api
                .list_workspace_roles(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &core_ws_id,
                    false,
                )
                .await;
            session_snapshot.purge();
            res
        };
        self.ensure_sharing_session_continuity(expected_session_id, "revoking document access")?;
        let roles_resp = roles_res.map_err(map_dpop_missing_to_vault_locked)?;

        let inherited_workspace_role = roles_resp
            .roles
            .into_iter()
            .find(|r| {
                r.resource_id.is_none()
                    && r.revoked_at.is_none()
                    && r.user_id == recipient_user_id.as_str()
            })
            .map(|r| r.role);

        tracing::info!(
            workspace_id = %core_ws_id,
            resource_id = %resource_id,
            recipient_user_id = %recipient_user_id,
            revoked = revoke_resp.revoked,
            revoked_envelopes = revoke_resp.revoked_envelopes,
            has_inherited_workspace_role = inherited_workspace_role.is_some(),
            "completed direct document access revocation"
        );

        Ok(RevokeDocumentAccessResponseDto {
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            recipient_user_id: recipient_user_id.as_str().to_owned(),
            revoked: revoke_resp.revoked,
            revoked_envelopes: revoke_resp.revoked_envelopes,
            has_inherited_workspace_role: inherited_workspace_role.is_some(),
            inherited_workspace_role,
        })
    }

    /// Immediately closes and zeroizes ALL open Rust-side document sessions, triggers
    /// all registered subsystem purge hooks (LOK workers, embedded editor buffers, I/O
    /// channels, viewer sessions, watermark cache, sync watchers), and scrubs active
    /// RAM-only session tokens & unlocked vault keys, transitioning the session to `Locked`.
    ///
    /// Preserves canonical lock order (`session` -> `active_documents`) and runs all
    /// teardown hooks strictly after releasing locks.
    #[must_use]
    pub fn purge_all_sessions(&self) -> PurgeSummary {
        let lock_res = self.lock_session();
        PurgeSummary {
            purged_document_sessions: lock_res.purged_document_sessions,
            purged_secret_targets: lock_res.purged_secret_targets,
        }
    }

    /// Synchronously purges all open document sessions and active session tokens
    /// when a desktop window is closed (`WindowEvent::CloseRequested` / `Destroyed`).
    #[must_use]
    pub fn purge_all_for_window_close(&self) -> PurgeSummary {
        self.purge_all_sessions()
    }

    /// Runs bounded best-effort edit-lease release (`WINDOW_CLOSE_LEASE_RELEASE_TIMEOUT`)
    /// strictly BEFORE synchronously scrubbing all open documents, session tokens, and
    /// device keys on approved window close (`approve_window_close`) — ONLY when display
    /// capture protection and sandbox posture are compliant (`H-1`). When either posture
    /// has failed, skips all network I/O and purges RAM immediately (`0 ms`).
    #[must_use]
    pub async fn purge_all_for_window_close_with_lease_release(&self) -> PurgeSummary {
        if self
            .ensure_display_capture_protection_for_document_access()
            .is_ok()
            && self.ensure_sandbox_allowed().is_ok()
        {
            let deadline =
                tokio::time::Instant::now() + crate::edit_lease::WINDOW_CLOSE_LEASE_RELEASE_TIMEOUT;
            self.release_active_edit_leases_best_effort(deadline).await;
        }
        self.purge_all_for_window_close()
    }

    /// Synchronously purges all open document sessions and triggers
    /// [`PurgeRegistry::on_file_close()`] + [`PurgeRegistry::on_app_termination()`]
    /// across all Rust-side secret handles upon application exit (`RunEvent::ExitRequested` / `Exit`).
    #[must_use]
    pub fn purge_all_for_app_exit(&self) -> PurgeSummary {
        let drained_docs = {
            let mut slot = lock_unpoisoned(&self.session);
            let _ = self.bump_login_generation_locked(&slot);
            slot.purge_handle_if_present();
            *slot = SessionSlot::Unauthenticated;
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_active_documents_locked(&mut docs)
        };

        self.edit_leases.cancel_all_and_abort_pending_releases();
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
        let mut slot = lock_unpoisoned(&self.session);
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
        if let Some(server_time) = profile.server_time_utc {
            self.api.record_server_time_utc(server_time);
        }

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
    /// (`session` -> `active_documents`), enforcing access-token and capability-claim
    /// expiration with deterministic RAM purge on expiry.
    pub fn document_session_summary(
        &self,
        doc_id: Uuid,
    ) -> Result<(Uuid, OpenDocumentSessionDto), DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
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
                *session_id
            }
        };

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
        Ok((session_id, doc.summary.clone()))
    }

    /// Returns `(user_id, username)` for the active non-expired authenticated session if
    /// and only if its `session_id` matches `expected_session_id`, purging expired sessions
    /// deterministically from RAM.
    pub(crate) fn authenticated_session_identity(
        &self,
        expected_session_id: Uuid,
    ) -> Result<(String, String), DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                user_id,
                username,
                access_expires_at,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to continue"
                            .to_owned(),
                    ));
                }
                Ok((user_id.clone(), username.clone()))
            }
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
        self.verify_authenticated_document_session_continuity(
            expected_session_id,
            document_session_id,
            true,
        )
    }

    /// Variant of [`Self::verify_authenticated_session_continuity`] that optionally permits
    /// verified [`veil_cli::CapabilityAccessMode::ViewOnly`] document sessions when
    /// `require_editable == false` (used strictly for read/render paths in read-only opens).
    pub(crate) fn verify_authenticated_document_session_continuity(
        &self,
        expected_session_id: Uuid,
        document_session_id: Option<Uuid>,
        require_editable: bool,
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
            if require_editable
                && doc.summary.access_mode != veil_cli::CapabilityAccessMode::Editable
            {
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
        self.with_document_plaintext_for_editor(document_session_id, expected_session_id, false, f)
    }

    /// Variant of [`Self::with_editable_document_plaintext`] that optionally permits
    /// verified [`veil_cli::CapabilityAccessMode::ViewOnly`] document sessions when
    /// `allow_view_only == true` (for read-only editor/viewer rendering).
    #[allow(clippy::used_underscore_binding)]
    pub(crate) fn with_document_plaintext_for_editor<R, F>(
        &self,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        allow_view_only: bool,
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

        if !allow_view_only && doc.summary.access_mode != veil_cli::CapabilityAccessMode::Editable {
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

    fn effective_nextcloud_sync_root(&self) -> Option<&Path> {
        match &self.config.storage_backend {
            StorageBackendConfig::NextcloudLocal { sync_root } => {
                sync_root.as_deref().or(self.config.sync_root.as_deref())
            }
            _ => None,
        }
    }

    /// Returns the configured local Nextcloud sync root directory, if set.
    #[must_use]
    pub fn sync_root(&self) -> Option<&Path> {
        self.effective_nextcloud_sync_root()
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

    /// Returns the currently registered custom [`StorageBackend`], or lazily initializes
    /// and caches the configured storage backend (`Nextcloud`, `S3`, `OneDrive`, or `GoogleDrive`)
    /// so workspace discovery works immediately before the first mount.
    #[must_use]
    pub fn storage_backend(&self) -> Option<Arc<dyn StorageBackend>> {
        if let Some(custom) = lock_unpoisoned(&self.custom_storage_backend).clone() {
            return Some(custom);
        }
        self.get_or_init_configured_backend()
            .ok()
            .map(|backend| backend.as_dyn())
    }

    /// Resolves the active [`StorageBackend`] (registered pluggable driver or configured
    /// `Nextcloud` / `S3` / `OneDrive` / `GoogleDrive` driver) and ensures `workspace_id` is mounted.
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
        let configured = self.get_or_init_configured_backend()?;
        let backend = configured.as_dyn();
        backend.mount_workspace(&storage_ws).await?;
        Ok(backend)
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

        if let Some(sync_root) = self.effective_nextcloud_sync_root() {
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
        if let Some((lease_sid, ws_id, res_id)) = self.edit_leases.on_document_closed(doc_id) {
            self.spawn_best_effort_release_for_live_session(lease_sid, ws_id, res_id);
        }
        let _ = self.watermark_state().clear_document(doc_id);
        let hooks: Vec<DocumentCloseHook> = lock_unpoisoned(&self.document_close_hooks).clone();
        let mut cleared = 0usize;
        for hook in hooks {
            cleared = cleared.saturating_add(hook(doc_id));
        }
        cleared
    }

    fn make_edit_lease_update_callback(&self) -> crate::edit_lease::EditLeaseUpdateCallback {
        let weak_session = Arc::downgrade(&self.session);
        let weak_docs = Arc::downgrade(&self.active_documents);
        Arc::new(move |expected_session_id, doc_id, next_lease| {
            let (Some(session_arc), Some(docs_arc)) = (weak_session.upgrade(), weak_docs.upgrade())
            else {
                return;
            };
            // Canonical lock order: `session` -> `active_documents`.
            let slot = lock_unpoisoned(&session_arc);
            if matches!(
                &*slot,
                SessionSlot::Authenticated { session_id, .. } if *session_id == expected_session_id
            ) {
                let mut docs = lock_unpoisoned(&docs_arc);
                if let Some(doc) = docs.docs.get_mut(&doc_id) {
                    doc.summary.edit_lease = next_lease;
                }
            }
        })
    }

    /// Bounded pre-purge best-effort `DELETE .../edit-lease` invoked strictly BEFORE
    /// synchronous RAM scrub on `lock_session_with_bounded_draft_flush` and `approve_window_close`.
    ///
    /// Signs all `DELETE` requests synchronously inside `session_handle.with_lock` (`M-5`) and
    /// dispatches multi-tab releases concurrently within the single shared `deadline`.
    pub(crate) async fn release_active_edit_leases_best_effort(
        &self,
        deadline: tokio::time::Instant,
    ) {
        let unique_leases = self.edit_leases.cancel_all_and_take_unique_resources();
        if unique_leases.is_empty() {
            return;
        }
        let now = self.now();
        let prepared_batch = {
            let slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Authenticated {
                    session_id,
                    access_expires_at,
                    handle,
                    unlocked_vault: Some((dev_id, vault_handle)),
                    ..
                } if now < *access_expires_at
                    && !handle.is_purged()
                    && !vault_handle.is_purged() =>
                {
                    let active_sid = *session_id;
                    let dpop_api = self.api_client_for_keypair(dev_id, vault_handle);
                    let requests = handle.with_lock(|s| {
                        if s.is_purged() || s.access_token.is_empty() {
                            return Vec::new();
                        }
                        unique_leases
                            .into_iter()
                            .filter(|(lease_sid, _, _)| *lease_sid == active_sid)
                            .filter_map(|(_, ws_id, res_id)| {
                                dpop_api
                                    .prepare_release_document_edit_lease(
                                        &s.access_token,
                                        &ws_id,
                                        &res_id,
                                    )
                                    .ok()
                            })
                            .collect::<Vec<_>>()
                    });
                    Some((dpop_api, requests))
                }
                _ => None,
            }
        };
        let Some((dpop_api, prepared_requests)) = prepared_batch else {
            return;
        };
        if prepared_requests.is_empty() {
            return;
        }
        let mut join_set = tokio::task::JoinSet::new();
        for prepared in prepared_requests {
            let api = dpop_api.clone();
            join_set.spawn(async move {
                let _ = api
                    .execute_prepared_release_document_edit_lease(prepared)
                    .await;
            });
        }
        let _ = tokio::time::timeout_at(deadline, async {
            while join_set.join_next().await.is_some() {}
        })
        .await;
        // Abort any remaining in-flight tasks immediately if `deadline` elapsed.
        join_set.abort_all();
    }

    pub(crate) fn sync_edit_lease_for_open_documents(
        &self,
        expected_session_id: Uuid,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        dto: &crate::edit_lease::DocumentEditLeaseDto,
    ) {
        if !(dto.acquired && dto.is_self) {
            self.edit_leases.cancel_resource_for_session(
                expected_session_id,
                workspace_id,
                resource_id,
            );
        }
        let (matching_doc_ids, live_hb_handles) = {
            let slot = lock_unpoisoned(&self.session);
            let mut docs = lock_unpoisoned(&self.active_documents);
            let mut ids = Vec::new();
            let hb = match &*slot {
                SessionSlot::Authenticated {
                    session_id,
                    handle,
                    unlocked_vault,
                    ..
                } if *session_id == expected_session_id => {
                    for (doc_id, doc) in &mut docs.docs {
                        if doc.summary.workspace_id == workspace_id.as_str()
                            && doc.summary.resource_id == resource_id.as_str()
                            && doc.summary.access_mode == CapabilityAccessMode::Editable
                        {
                            doc.summary.edit_lease = Some(dto.clone());
                            ids.push(*doc_id);
                        }
                    }
                    if dto.acquired
                        && dto.is_self
                        && !ids.is_empty()
                        && let Some((dev_id, vault_handle)) = unlocked_vault
                        && !handle.is_purged()
                        && !vault_handle.is_purged()
                    {
                        Some((
                            handle.clone(),
                            self.api_client_for_keypair(dev_id, vault_handle),
                            vault_handle.clone(),
                        ))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            (ids, hb)
        };
        if let Some((live_session_handle, live_dpop_api, live_vault_handle)) = live_hb_handles {
            let display_protection = lock_unpoisoned(&self.display_protection).clone();
            let on_lease_updated = self.make_edit_lease_update_callback();
            for doc_id in matching_doc_ids {
                let hb_gen = self.edit_leases.start_heartbeat(
                    crate::edit_lease::StartEditLeaseHeartbeatParams {
                        session_id: expected_session_id,
                        document_session_id: doc_id,
                        workspace_id: workspace_id.clone(),
                        resource_id: resource_id.clone(),
                        session_handle: live_session_handle.clone(),
                        dpop_api: live_dpop_api.clone(),
                        vault_handle: live_vault_handle.clone(),
                        clock: Arc::clone(&self.clock),
                        display_protection: display_protection.clone(),
                        on_lease_updated: Some(Arc::clone(&on_lease_updated)),
                    },
                );
                let still_live = self.is_authenticated_session(expected_session_id)
                    && lock_unpoisoned(&self.active_documents)
                        .docs
                        .contains_key(&doc_id);
                if !still_live {
                    self.edit_leases
                        .cancel_document_if_generation(doc_id, hb_gen);
                }
            }
        }
    }

    pub(crate) fn cancel_edit_lease_heartbeats_for_resource(
        &self,
        expected_session_id: Uuid,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        self.edit_leases
            .cancel_resource_for_session_returning_handles(
                expected_session_id,
                workspace_id,
                resource_id,
            )
    }

    pub(crate) fn clear_edit_lease_for_open_documents(
        &self,
        expected_session_id: Uuid,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) {
        self.edit_leases.cancel_resource_for_session(
            expected_session_id,
            workspace_id,
            resource_id,
        );
        let slot = lock_unpoisoned(&self.session);
        if matches!(&*slot, SessionSlot::Authenticated { session_id, .. } if *session_id == expected_session_id)
        {
            let mut docs = lock_unpoisoned(&self.active_documents);
            for doc in docs.docs.values_mut() {
                if doc.summary.workspace_id == workspace_id.as_str()
                    && doc.summary.resource_id == resource_id.as_str()
                {
                    doc.summary.edit_lease = None;
                }
            }
        }
    }

    fn spawn_best_effort_release_if_unheld(
        &self,
        lease_session_id: Uuid,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) {
        let has_other_holder = {
            let docs = lock_unpoisoned(&self.active_documents);
            docs.docs.values().any(|doc| {
                doc.summary.workspace_id == workspace_id.as_str()
                    && doc.summary.resource_id == resource_id.as_str()
                    && doc
                        .summary
                        .edit_lease
                        .as_ref()
                        .is_some_and(|l| l.acquired && l.is_self)
            })
        };
        if !has_other_holder {
            self.spawn_best_effort_release_for_live_session(
                lease_session_id,
                workspace_id,
                resource_id,
            );
        }
    }

    fn spawn_best_effort_release_for_live_session(
        &self,
        lease_session_id: Uuid,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // H-2: Snapshot `purge_epoch` strictly BEFORE spawning so any concurrent
        // emergency RAM purge (`cancel_all_and_abort_pending_releases`) causes
        // `track_pending_release_if_epoch` to immediately abort the spawned task.
        let start_epoch = self.edit_leases.current_purge_epoch();
        let now = self.now();
        let live_handles = {
            let slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Authenticated {
                    session_id,
                    access_expires_at,
                    handle,
                    unlocked_vault: Some((dev_id, vault_handle)),
                    ..
                } if *session_id == lease_session_id
                    && now < *access_expires_at
                    && !handle.is_purged()
                    && !vault_handle.is_purged() =>
                {
                    Some((
                        self.api_client_for_keypair(dev_id, vault_handle),
                        vault_handle.clone(),
                        handle.clone(),
                    ))
                }
                _ => None,
            }
        };
        let Some((dpop_api, vault_handle, session_handle)) = live_handles else {
            return;
        };
        let session_handle_for_task = session_handle.clone();
        let join = rt.spawn(async move {
            if session_handle_for_task.is_purged() || vault_handle.is_purged() {
                return;
            }
            // M-5: Build and DPoP-sign synchronously inside `session_handle.with_lock`
            // so ZERO bare `SecretText` bearer copies exist across `.await`.
            let prepared = session_handle_for_task.with_lock(|s| {
                if s.is_purged() || s.access_token.is_empty() || vault_handle.is_purged() {
                    return None;
                }
                dpop_api
                    .prepare_release_document_edit_lease(
                        &s.access_token,
                        &workspace_id,
                        &resource_id,
                    )
                    .ok()
            });
            if let Some(req) = prepared {
                let _ = tokio::time::timeout(
                    crate::edit_lease::LEASE_RELEASE_TIMEOUT,
                    dpop_api.execute_prepared_release_document_edit_lease(req),
                )
                .await;
            }
        });
        let _ = self.edit_leases.track_pending_release_if_epoch(
            join.abort_handle(),
            start_epoch,
            session_handle.is_purged(),
        );
    }

    fn notify_document_path_synced(
        &self,
        doc_id: Uuid,
        virtual_path: &str,
        original_filename: &str,
    ) {
        // Executed strictly with ZERO `DesktopAppState` session/active_documents locks held.
        let hooks: Vec<DocumentPathSyncHook> =
            lock_unpoisoned(&self.document_path_sync_hooks).clone();
        for hook in hooks {
            let _ = hook(doc_id, virtual_path, original_filename);
        }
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

    /// Atomically purges an expired `SessionSlot::Authenticated` or `PendingTotp` handle,
    /// transitions the slot to `SessionSlot::Locked`, and drains all active documents under
    /// canonical lock order (`session` -> `active_documents`).
    ///
    /// Caller MUST drop `slot` BEFORE calling [`Self::finalize_expired_session_purge`].
    fn transition_expired_session_locked(
        &self,
        slot: &mut SessionSlot,
    ) -> Vec<ActiveDocumentSession> {
        let next = match &*slot {
            SessionSlot::PendingTotp {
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
            SessionSlot::Authenticated {
                handle,
                user_id,
                username,
                role,
                totp_enrolled,
                active_device_id,
                unlocked_vault,
                ..
            } => {
                handle.purge_now();
                if let Some((_, vault_handle)) = unlocked_vault {
                    vault_handle.purge_now();
                }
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
        self.edit_leases.cancel_all_and_abort_pending_releases();
        let doc_purge = self.purge_drained_documents(drained_docs);
        let _file_close_report = self.session_registry.on_file_close();
        let _idle_report = self.session_registry.on_idle_timeout();
        tracing::warn!(
            purged_document_sessions = doc_purge.purged_document_sessions,
            purged_secret_targets = doc_purge.purged_secret_targets,
            "purged expired desktop session and active document sessions"
        );
    }

    pub(crate) fn is_authenticated_session(&self, expected_session_id: Uuid) -> bool {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    false
                } else {
                    true
                }
            }
            _ => false,
        }
    }

    /// Atomically verifies `expected_login_gen` before clearing any prior session/documents
    /// and committing `local_session`. If a concurrent lock, logout, newer login, window
    /// close, or app exit superseded `expected_login_gen`, leaves current session state
    /// completely untouched, scrubs `local_session`, revokes the stale remote session using
    /// an isolated operation-scoped token snapshot, and returns `Err(DesktopError::SessionLocked(_))`.
    async fn commit_login_session_slot(
        &self,
        expected_login_gen: u64,
        mut local_session: LocalSession,
        build_slot: impl FnOnce(SharedSecretHandle<LocalSession>) -> SessionSlot,
    ) -> Result<(), DesktopError> {
        // Snapshot revocation tokens into an isolated operation-scoped registry BEFORE
        // publishing `local_session` to `self.session_registry` so a concurrent
        // `self.session_registry.on_file_close()` can never zeroize the tokens needed
        // to revoke a superseded remote session.
        let op_registry = PurgeRegistry::new();
        let _op_purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let backup_tokens = op_registry.register_secret(RevokeSessionTokens {
            access_token: local_session.access_token.clone(),
            refresh_token: local_session.refresh_token.clone(),
            access_expires_at: local_session.access_expires_at,
        });

        // Synchronously serialize Phase-1 prior-session teardown + Phase-2 commit across
        // concurrent `commit_login_session_slot` calls (`login_commit_lock` -> `self.session`
        // -> `self.active_documents`). Dropped strictly before any `.await`.
        let commit_outcome: Result<Vec<ActiveDocumentSession>, ()> = {
            let _commit_guard = lock_unpoisoned(&self.login_commit_lock);

            // Phase 1: Verify generation under `self.session` BEFORE tearing down any prior session.
            let phase1 = {
                let mut slot = lock_unpoisoned(&self.session);
                if self.is_login_generation_current_locked(&slot, expected_login_gen) {
                    let mut docs = lock_unpoisoned(&self.active_documents);
                    let needs_prior_purge = matches!(
                        &*slot,
                        SessionSlot::PendingTotp { .. } | SessionSlot::Authenticated { .. }
                    ) || !docs.docs.is_empty();
                    if needs_prior_purge {
                        slot.purge_handle_if_present();
                        *slot = SessionSlot::Unauthenticated;
                        Ok(Some(drain_active_documents_locked(&mut docs)))
                    } else {
                        Ok(None)
                    }
                } else {
                    Err(())
                }
            };

            match phase1 {
                Err(()) => {
                    local_session.purge();
                    Err(())
                }
                Ok(prior_drained) => {
                    if let Some(drained) = prior_drained {
                        self.edit_leases.cancel_all_and_abort_pending_releases();
                        let _ = self.purge_drained_documents(drained);
                        // `_commit_guard` prevents any newer login from entering Phase 2 and
                        // registering a live handle in `self.session_registry` until this
                        // prior-session `on_file_close()` teardown finishes.
                        let _ = self.session_registry.on_file_close();
                    }

                    // Phase 2: Re-verify generation atomically under `self.session` ->
                    // `self.active_documents`, and register `local_session` in
                    // `self.session_registry` ONLY after confirming `expected_login_gen` is
                    // still current (`PurgeRegistry::register_secret` acquires only its own
                    // leaf mutex and never calls back into `DesktopAppState`).
                    let mut slot = lock_unpoisoned(&self.session);
                    if self.is_login_generation_current_locked(&slot, expected_login_gen) {
                        let handle = self.session_registry.register_secret(local_session);
                        if handle.is_purged() {
                            handle.purge_now();
                            Err(())
                        } else {
                            slot.purge_handle_if_present();
                            *slot = build_slot(handle);
                            let mut docs = lock_unpoisoned(&self.active_documents);
                            Ok(drain_active_documents_locked(&mut docs))
                        }
                    } else {
                        local_session.purge();
                        Err(())
                    }
                }
            }
        };

        if let Ok(racing_docs) = commit_outcome {
            backup_tokens.purge_now();
            let _ = self.purge_drained_documents(racing_docs);
            Ok(())
        } else {
            let tokens_copy = backup_tokens.with_lock(|v| RevokeSessionTokens {
                access_token: v.access_token.clone(),
                refresh_token: v.refresh_token.clone(),
                access_expires_at: v.access_expires_at,
            });
            let _ = self.revoke_tokens_remote(&tokens_copy).await;
            drop(tokens_copy);
            backup_tokens.purge_now();
            tracing::warn!("aborted stale in-flight login during commit; remote session revoked");
            Err(DesktopError::SessionLocked(
                "login superseded by concurrent lock, logout, or newer login".to_owned(),
            ))
        }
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
                handle,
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
                let copy = handle.with_lock(|v| v.clone());
                Ok((op_registry.register_secret(copy), *session_id))
            }
        }
    }

    /// Clones the active authenticated [`LocalSession`] into `op_registry` ONLY when the
    /// session is active (non-expired) AND holds a fresh, non-empty TOTP step-up assertion
    /// with strictly more than `min_step_up_remaining_secs` remaining before expiration.
    fn clone_authenticated_session_with_step_up(
        &self,
        op_registry: &PurgeRegistry,
        min_step_up_remaining_secs: i64,
    ) -> Result<(SharedSecretHandle<LocalSession>, Uuid), DesktopError> {
        let now = self.now();
        let min_step_up_deadline = now + chrono::Duration::seconds(min_step_up_remaining_secs);
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before managing document sharing".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
            SessionSlot::Authenticated {
                handle,
                session_id,
                access_expires_at,
                step_up_expires_at,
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
                let step_up_fresh = step_up_expires_at
                    .is_some_and(|exp| exp > min_step_up_deadline)
                    && handle.with_lock(|session| {
                        !session.is_purged()
                            && session
                                .step_up_token
                                .as_ref()
                                .is_some_and(|tok| !tok.is_empty())
                    });
                if !step_up_fresh {
                    return Err(DesktopError::TotpRequired(
                        "fresh TOTP verification is required to manage document sharing".to_owned(),
                    ));
                }
                let copy = handle.with_lock(|v| v.clone());
                Ok((op_registry.register_secret(copy), *session_id))
            }
        }
    }

    /// Verifies session continuity AND requires strictly more than `min_step_up_remaining_secs`
    /// left on the active TOTP step-up assertion before mutating server role bindings.
    fn ensure_sharing_step_up_margin(
        &self,
        expected_session_id: Uuid,
        min_step_up_remaining_secs: i64,
        context: &str,
    ) -> Result<(), DesktopError> {
        let now = self.now();
        let min_step_up_deadline = now + chrono::Duration::seconds(min_step_up_remaining_secs);
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                handle,
                session_id,
                access_expires_at,
                step_up_expires_at,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(format!(
                        "desktop session expired while {context}"
                    )));
                }
                let step_up_fresh = step_up_expires_at
                    .is_some_and(|exp| exp > min_step_up_deadline)
                    && handle.with_lock(|session| {
                        !session.is_purged()
                            && session
                                .step_up_token
                                .as_ref()
                                .is_some_and(|tok| !tok.is_empty())
                    });
                if !step_up_fresh {
                    return Err(DesktopError::TotpRequired(
                        "fresh TOTP verification is required before modifying sharing permissions"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(format!(
                "desktop session ended while {context}"
            ))),
            SessionSlot::PendingTotp { .. }
            | SessionSlot::Locked { .. }
            | SessionSlot::Authenticated { .. } => Err(DesktopError::SessionLocked(format!(
                "desktop session locked or changed while {context}"
            ))),
        }
    }

    /// Enforces strict `expected_session_id` and access-expiry continuity before and after
    /// every `.await` during document sharing and access-management operations.
    fn ensure_sharing_session_continuity(
        &self,
        expected_session_id: Uuid,
        context: &str,
    ) -> Result<(), DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    Err(DesktopError::SessionLocked(format!(
                        "desktop session expired while {context}"
                    )))
                } else {
                    Ok(())
                }
            }
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(format!(
                "desktop session ended while {context}"
            ))),
            SessionSlot::PendingTotp { .. }
            | SessionSlot::Locked { .. }
            | SessionSlot::Authenticated { .. } => Err(DesktopError::SessionLocked(format!(
                "desktop session locked or changed while {context}"
            ))),
        }
    }

    fn clone_authenticated_session_with_epochs(
        &self,
        op_registry: &PurgeRegistry,
    ) -> Result<(SharedSecretHandle<LocalSession>, Uuid, u64, u64), DesktopError> {
        // Canonical lock order: `session` -> `active_documents`.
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
                handle,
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
    ) -> Result<SharedSecretHandle<UnlockedDeviceKeypair>, DesktopError> {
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

        let lock_policy = self.config.keystore_memory_lock_policy;
        let keypair = passphrase_handle
            .with_lock(|pw| keystore.unlock_with_policy(pw, op_registry, lock_policy))
            .map_err(|err| map_keystore_unlock_error(err, lock_policy))?;
        if lock_policy == MemoryLockPolicy::BestEffort && !keypair.is_locked() {
            tracing::warn!(
                keystore_memory_lock_policy = "best_effort",
                "ephemeral local device keystore unlocked without OS page pinning due to explicit best_effort policy"
            );
        }
        self.record_active_device_id_if_authenticated(&expected_user_id, device_id);
        Ok(op_registry.register_secret(keypair))
    }

    fn record_active_device_id_if_authenticated(
        &self,
        expected_user_id: &str,
        device_id: &DeviceId,
    ) {
        let mut slot = lock_unpoisoned(&self.session);
        if let SessionSlot::Authenticated {
            handle,
            user_id,
            active_device_id,
            ..
        } = &mut *slot
            && user_id == expected_user_id
        {
            let dev_str = device_id.as_str().to_owned();
            if active_device_id.as_deref() != Some(dev_str.as_str()) {
                *active_device_id = Some(dev_str.clone());
                handle.with_lock(|s| {
                    s.active_device_id = Some(dev_str);
                });
            }
        }
    }

    fn get_or_init_configured_backend(&self) -> Result<ConfiguredStorageBackend, DesktopError> {
        let mut slot = lock_unpoisoned(&self.configured_storage_backend);
        if let Some(existing) = slot.as_ref() {
            return Ok(existing.clone());
        }
        let built = self
            .config
            .storage_backend
            .build_configured_backend(self.config.sync_root.as_deref())?;
        *slot = Some(built.clone());
        Ok(built)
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
        let configured = self.get_or_init_configured_backend()?;
        match configured {
            ConfiguredStorageBackend::NextcloudLocal(nextcloud) => {
                nextcloud.mount_workspace(&storage_ws).await?;
                let conflicts = nextcloud.list_conflicts(&storage_ws)?;
                Ok((nextcloud as Arc<dyn StorageBackend>, conflicts))
            }
            ConfiguredStorageBackend::NextcloudWebDav(nextcloud) => {
                nextcloud.mount_workspace(&storage_ws).await?;
                let conflicts = nextcloud.list_conflicts(&storage_ws).await?;
                Ok((nextcloud as Arc<dyn StorageBackend>, conflicts))
            }
            ConfiguredStorageBackend::Generic(backend) => {
                backend.mount_workspace(&storage_ws).await?;
                Ok((backend, Vec::new()))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Editor In-Memory I/O & Atomic Save/Rotation Helpers (#37 / #38)
    // -----------------------------------------------------------------------

    /// Returns a shallow-cloned [`VeilApiClient`] configured to sign per-request `DPoP` proofs
    /// with `device_id` and `keypair`, sharing the underlying connection pool and calibrated
    /// clock-skew offset with `self.api`.
    #[must_use]
    pub(crate) fn api_client_for_keypair(
        &self,
        device_id: &DeviceId,
        keypair: &SharedSecretHandle<UnlockedDeviceKeypair>,
    ) -> VeilApiClient {
        self.api
            .with_clock(Arc::clone(&self.clock))
            .with_dpop_signer(device_id.clone(), keypair.clone())
    }

    /// Returns a `DPoP`-capable [`VeilApiClient`] backed by the RAM-cached `unlocked_vault`
    /// for `expected_session_id` (zero extra passphrase prompts), falling back cleanly:
    /// - If `unlocked_vault` is `Some` and live, returns [`Self::api_client_for_keypair`].
    /// - If `unlocked_vault` is `None` and the active device's local keystore on disk is v3
    ///   (`has_signing_key()`), returns `Err(DesktopError::VaultLocked)` so
    ///   `JitAuthCoordinator.runWithJitAuth` triggers `"Unlock Veil"` cleanly.
    /// - Otherwise (legacy v1/v2 keystore or unit-test session without a local v3 keystore),
    ///   returns a clock-wired clone of `self.api`.
    pub(crate) async fn require_dpop_or_legacy_api_client(
        &self,
        expected_session_id: Uuid,
    ) -> Result<VeilApiClient, DesktopError> {
        let (vault_opt, active_device_id, user_id) = {
            let slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Authenticated {
                    session_id,
                    user_id,
                    active_device_id,
                    unlocked_vault,
                    ..
                } if *session_id == expected_session_id => (
                    unlocked_vault.clone(),
                    active_device_id.clone(),
                    user_id.clone(),
                ),
                _ => {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked, logged out, or switched".to_owned(),
                    ));
                }
            }
        };

        if let Some((dev_id, handle)) = vault_opt {
            if !handle.is_purged() {
                return Ok(self.api_client_for_keypair(&dev_id, &handle));
            }
            return Err(DesktopError::VaultLocked(
                "local vault keypair was purged; unlock Veil to continue".to_owned(),
            ));
        }

        if let Some(raw_dev_id) = active_device_id
            && let Ok(dev_id) = DeviceId::new(&raw_dev_id)
        {
            let ks_path = self.store.device_keystore_path(&dev_id);
            let expected_uid = user_id;
            let has_v3_signing_key = tokio::task::spawn_blocking(move || {
                ks_path.exists()
                    && EncryptedDeviceKeystore::load(&ks_path)
                        .is_ok_and(|ks| ks.user_id == expected_uid && ks.has_signing_key())
            })
            .await
            .unwrap_or(false);
            if has_v3_signing_key {
                return Err(DesktopError::VaultLocked(
                    "local vault is locked; unlock Veil to sign device proof-of-possession"
                        .to_owned(),
                ));
            }
        }

        Ok(self.api.with_clock(Arc::clone(&self.clock)))
    }

    /// Returns a clock-wired [`VeilApiClient`] that attaches `DPoP` signing when the
    /// session's RAM `unlocked_vault` is currently unlocked and live, or falls back to a
    /// Bearer-only client WITHOUT failing `VaultLocked` when the vault is locked.
    ///
    /// Used by read-only `GET /v1/devices` (`list_account_devices`), which enforces
    /// `require_session` only on `veil-server`.
    pub(crate) fn optional_dpop_or_bearer_api_client(
        &self,
        expected_session_id: Uuid,
    ) -> Result<VeilApiClient, DesktopError> {
        let vault_opt = {
            let slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Authenticated {
                    session_id,
                    unlocked_vault,
                    ..
                } if *session_id == expected_session_id => unlocked_vault.clone(),
                _ => {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked, logged out, or switched".to_owned(),
                    ));
                }
            }
        };

        if let Some((dev_id, handle)) = vault_opt
            && !handle.is_purged()
        {
            return Ok(self.api_client_for_keypair(&dev_id, &handle));
        }

        Ok(self.api.with_clock(Arc::clone(&self.clock)))
    }

    /// Atomically snapshots `(user_id, active_device_id, unlocked_vault_device_id)` for
    /// `expected_session_id` under `self.session`.
    pub(crate) fn authenticated_session_device_snapshot(
        &self,
        expected_session_id: Uuid,
    ) -> Result<(String, Option<String>, Option<DeviceId>), DesktopError> {
        let slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                user_id,
                active_device_id,
                unlocked_vault,
                ..
            } if *session_id == expected_session_id => {
                let unlocked_dev_id = unlocked_vault
                    .as_ref()
                    .and_then(|(dev_id, handle)| (!handle.is_purged()).then(|| dev_id.clone()));
                Ok((user_id.clone(), active_device_id.clone(), unlocked_dev_id))
            }
            _ => Err(DesktopError::SessionLocked(
                "desktop session locked, logged out, or switched".to_owned(),
            )),
        }
    }

    /// Atomically checks whether the current session slot (including `Authenticated`,
    /// `Locked`, or `PendingTotp`) carries `revoked_device_id` — or matches
    /// `expected_session_id` when `force_if_session_matches` is `true` — and, if so,
    /// deterministically purges all RAM secrets, unlocked vault handles, active documents,
    /// watermark state, and subsystem purge hooks, transitioning directly to
    /// `SessionSlot::Unauthenticated` so a revoked device is never retained in RAM or
    /// carried forward in `SessionSlot::Locked`.
    ///
    /// Returns `(true, summary)` if a matching slot was purged and transitioned to
    /// `Unauthenticated`, or `(false, zero_summary)` otherwise.
    ///
    /// Enforces canonical lock order (`session` -> `active_documents`) and releases all
    /// mutexes before invoking purge hooks.
    #[must_use]
    pub(crate) fn purge_session_for_revoked_device_if_matching(
        &self,
        expected_session_id: Uuid,
        revoked_device_id: &DeviceId,
        force_if_session_matches: bool,
    ) -> (bool, PurgeSummary) {
        let zero_summary = PurgeSummary {
            purged_document_sessions: 0,
            purged_secret_targets: 0,
        };
        let (drained_docs, raw_user_id) = {
            let mut slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Authenticated {
                    handle,
                    session_id,
                    user_id,
                    active_device_id,
                    unlocked_vault,
                    ..
                } => {
                    let device_matches = active_device_id.as_deref()
                        == Some(revoked_device_id.as_str())
                        || unlocked_vault
                            .as_ref()
                            .is_some_and(|(dev_id, _)| dev_id == revoked_device_id);
                    let forced_match =
                        *session_id == expected_session_id && force_if_session_matches;
                    if !(device_matches || forced_match) {
                        return (false, zero_summary);
                    }
                    let uid = user_id.clone();
                    let _ = self.bump_login_generation_locked(&slot);
                    self.logout_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    handle.purge_now();
                    if let Some((_, vault_handle)) = unlocked_vault {
                        vault_handle.purge_now();
                    }
                    *slot = SessionSlot::Unauthenticated;
                    let mut docs = lock_unpoisoned(&self.active_documents);
                    (drain_active_documents_locked(&mut docs), uid)
                }
                SessionSlot::Locked {
                    user_id,
                    active_device_id,
                    ..
                } if active_device_id.as_deref() == Some(revoked_device_id.as_str()) => {
                    let uid = user_id.clone();
                    let _ = self.bump_login_generation_locked(&slot);
                    self.logout_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    *slot = SessionSlot::Unauthenticated;
                    let mut docs = lock_unpoisoned(&self.active_documents);
                    (drain_active_documents_locked(&mut docs), uid)
                }
                SessionSlot::PendingTotp {
                    handle,
                    user_id,
                    active_device_id,
                    ..
                } if active_device_id.as_deref() == Some(revoked_device_id.as_str()) => {
                    let uid = user_id.clone();
                    let _ = self.bump_login_generation_locked(&slot);
                    self.logout_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    handle.purge_now();
                    *slot = SessionSlot::Unauthenticated;
                    let mut docs = lock_unpoisoned(&self.active_documents);
                    (drain_active_documents_locked(&mut docs), uid)
                }
                _ => {
                    return (false, zero_summary);
                }
            }
        };

        self.edit_leases.cancel_all_and_abort_pending_releases();
        let doc_purge = self.purge_drained_documents(drained_docs);
        self.watermark_state().purge();
        let file_close_report = self.session_registry.on_file_close();
        let idle_report = self.session_registry.on_idle_timeout();
        self.wipe_user_drafts_on_logout_best_effort(&raw_user_id);

        tracing::info!(
            purged_document_sessions = doc_purge.purged_document_sessions,
            "purged desktop session and credentials after self-device revocation"
        );

        (
            true,
            PurgeSummary {
                purged_document_sessions: doc_purge.purged_document_sessions,
                purged_secret_targets: doc_purge.purged_secret_targets
                    + file_close_report.purged_targets
                    + idle_report.purged_targets,
            },
        )
    }

    /// Convenience delegate to [`crate::workspace_keys::rotate_workspace_wkek_inner`].
    pub async fn rotate_workspace_wkek(
        &self,
        request: crate::workspace_keys::RotateWorkspaceWkekRequest,
    ) -> Result<crate::workspace_keys::RotateWorkspaceWkekResponseDto, DesktopError> {
        crate::workspace_keys::rotate_workspace_wkek_inner(self, request).await
    }

    /// Convenience delegate to [`crate::workspace_keys::list_account_devices_inner`].
    pub async fn list_account_devices(
        &self,
        request: crate::workspace_keys::ListAccountDevicesRequest,
    ) -> Result<crate::workspace_keys::AccountDevicesDto, DesktopError> {
        crate::workspace_keys::list_account_devices_inner(self, request).await
    }

    /// Convenience delegate to [`crate::workspace_keys::revoke_account_device_inner`].
    pub async fn revoke_account_device(
        &self,
        request: crate::workspace_keys::RevokeAccountDeviceRequest,
    ) -> Result<crate::workspace_keys::RevokeAccountDeviceResponseDto, DesktopError> {
        crate::workspace_keys::revoke_account_device_inner(self, request).await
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
        let mut slot = lock_unpoisoned(&self.session);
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
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to save".to_owned(),
                    ));
                }
                let copy = handle.with_lock(|v| v.clone());
                (op_registry.register_secret(copy), *session_id)
            }
        };

        let mut docs_state = lock_unpoisoned(&self.active_documents);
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
            let expired_doc = docs_state.docs.remove(&document_session_id);
            drop(docs_state);
            drop(slot);
            if let Some(doc_session) = expired_doc {
                let _ = doc_session.purge_and_close();
                drop(doc_session);
                let _ = self.notify_document_closed(document_session_id);
            }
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
            is_workspace_wrapped: doc.is_workspace_wrapped,
            wrapped_wk_version: doc.wrapped_wk_version,
            metadata_handle,
            initial_switch_epoch: docs_state.workspace_switch_epoch,
        })
    }

    /// Resolves the target [`DeviceId`] and acquires an unlocked local device keypair
    /// (v2 hybrid `X25519 + ML-KEM-768` or v1 classical `X25519`):
    /// - When `passphrase_handle` is `Some`, unlocks ephemerally into `op_registry` without
    ///   retaining the passphrase (`ResolvedDeviceKeypair { ephemeral: true }`).
    /// - When `passphrase_handle` is `None`, borrows the active session's RAM-only
    ///   `unlocked_vault` (`ephemeral: false`) or fails closed with [`DesktopError::VaultLocked`].
    pub(crate) fn resolve_and_unlock_device_keypair(
        &self,
        session_handle: &SharedSecretHandle<LocalSession>,
        expected_session_id: Uuid,
        explicit_device_id: Option<&str>,
        passphrase_handle: Option<&SharedSecretHandle<SecretText>>,
        op_registry: &PurgeRegistry,
    ) -> Result<(DeviceId, ResolvedDeviceKeypair), DesktopError> {
        if let Some(pw_handle) = passphrase_handle {
            let device_id = session_handle
                .with_lock(|session| resolve_device_id(session, explicit_device_id))?;
            let keypair_handle =
                self.unlock_device_keypair(session_handle, &device_id, pw_handle, op_registry)?;
            return Ok((
                device_id,
                ResolvedDeviceKeypair {
                    handle: keypair_handle,
                    ephemeral: true,
                },
            ));
        }

        let requested_device = explicit_device_id
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(DeviceId::new)
            .transpose()?;

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before accessing encrypted workspaces".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                unlocked_vault,
                ..
            } => {
                if *session_id != expected_session_id {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed; please retry".to_owned(),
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
                let Some((cached_device_id, vault_handle)) = unlocked_vault else {
                    return Err(DesktopError::VaultLocked(
                        "local vault is locked; unlock Veil to continue".to_owned(),
                    ));
                };
                if vault_handle.is_purged() {
                    return Err(DesktopError::VaultLocked(
                        "local vault is locked; unlock Veil to continue".to_owned(),
                    ));
                }
                if let Some(ref req_dev) = requested_device
                    && req_dev != cached_device_id
                {
                    return Err(DesktopError::VaultLocked(format!(
                        "local vault is not unlocked for device `{req_dev}`"
                    )));
                }
                Ok((
                    cached_device_id.clone(),
                    ResolvedDeviceKeypair {
                        handle: vault_handle.clone(),
                        ephemeral: false,
                    },
                ))
            }
        }
    }

    /// Re-verifies exact `expected_session_id`, access-token expiry, workspace-switch epoch,
    /// active document presence, capability-claim expiry, and `CapabilityAccessMode::Editable`
    /// continuity across `.await` boundaries strictly in canonical lock order
    /// (`session` -> `active_documents`), purging expired sessions/documents from RAM.
    pub(crate) fn verify_save_session_continuity(
        &self,
        expected_session_id: Uuid,
        document_session_id: Uuid,
        initial_switch_epoch: u64,
    ) -> Result<(), DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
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
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired while saving document".to_owned(),
                    ));
                }
            }
        }

        let mut docs_state = lock_unpoisoned(&self.active_documents);
        if docs_state.workspace_switch_epoch != initial_switch_epoch {
            return Err(DesktopError::SessionLocked(
                "workspace switched or purged while saving document".to_owned(),
            ));
        }
        let Some(doc) = docs_state.docs.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if now >= doc.summary.claim_expires_at {
            let expired_doc = docs_state.docs.remove(&document_session_id);
            drop(docs_state);
            drop(slot);
            if let Some(doc_session) = expired_doc {
                let _ = doc_session.purge_and_close();
                drop(doc_session);
                let _ = self.notify_document_closed(document_session_id);
            }
            return Err(DesktopError::CapabilityDenied(
                "document capability claim expired while saving document".to_owned(),
            ));
        }
        if doc.summary.access_mode != CapabilityAccessMode::Editable {
            return Err(DesktopError::CapabilityDenied(
                "document session is view-only; save rejected".to_owned(),
            ));
        }
        Ok(())
    }

    /// Snapshots an active non-expired authenticated session along with its
    /// `workspace_switch_epoch` and `display_protection_purge_epoch` in canonical
    /// lock order (`session` -> `active_documents`), enforcing display-capture
    /// protection, sandbox posture, optional `expected_session_id`, and strict
    /// access-token expiry (`now < access_expires_at`, atomically purging on expiry).
    pub(crate) fn clone_non_expired_authenticated_session(
        &self,
        expected_session_id: Option<Uuid>,
        op_registry: &PurgeRegistry,
    ) -> Result<(SharedSecretHandle<LocalSession>, Uuid, u64, u64), DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;
        self.ensure_sandbox_allowed()?;

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before mutating workspace pages".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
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
                        "active desktop session changed; workspace mutation denied".to_owned(),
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

    /// Verifies locally that the active authenticated session (`expected_session_id`)
    /// holds a non-expired TOTP step-up token (`step_up_expires_at > now`).
    ///
    /// Used as a fail-closed pre-flight guard before opening OS file pickers, reading
    /// host files, or staging encrypted blobs so missing/expired step-up triggers
    /// `DesktopError::TotpRequired` immediately without unnecessary side effects.
    pub(crate) fn ensure_fresh_step_up(
        &self,
        expected_session_id: Uuid,
    ) -> Result<(), DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before mutating workspace documents".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
            SessionSlot::Authenticated {
                handle,
                session_id,
                access_expires_at,
                step_up_expires_at,
                ..
            } => {
                if *session_id != expected_session_id {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed; workspace mutation denied".to_owned(),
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
                let has_fresh_step_up = step_up_expires_at.is_some_and(|exp| exp > now)
                    && handle.with_lock(|sess| sess.step_up_token.is_some());
                if !has_fresh_step_up {
                    return Err(DesktopError::TotpRequired(
                        "fresh TOTP step-up verification is required for workspace mutations"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Re-verifies workspace mutation continuity across `.await` boundaries in canonical
    /// lock order (`session` -> `active_documents`), checking display-capture protection,
    /// `failure_epoch`, `display_protection_purge_epoch`, `workspace_switch_epoch`,
    /// `expected_session_id`, and strict access-token expiry (`now < access_expires_at`).
    pub(crate) fn verify_workspace_mutation_continuity(
        &self,
        expected_session_id: Uuid,
        initial_switch_epoch: u64,
        initial_display_purge_epoch: u64,
        initial_display_guard: Option<&(Arc<DisplayProtectionManager>, u64)>,
    ) -> Result<(), DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;
        if let Some((mgr, initial_failure_epoch)) = initial_display_guard {
            mgr.ensure_sensitive_document_access_allowed()?;
            if mgr.failure_epoch() != *initial_failure_epoch {
                return Err(DesktopError::SecurityPolicyViolation(
                    "display capture protection tripped during workspace mutation; failing closed"
                        .to_owned(),
                ));
            }
        }

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "desktop session ended during workspace mutation".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "TOTP verification required; workspace mutation aborted".to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked during workspace mutation".to_owned(),
                ));
            }
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } => {
                if *session_id != expected_session_id {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed during workspace mutation".to_owned(),
                    ));
                }
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired during workspace mutation".to_owned(),
                    ));
                }
            }
        }

        let docs_state = lock_unpoisoned(&self.active_documents);
        if docs_state.display_protection_purge_epoch != initial_display_purge_epoch {
            return Err(DesktopError::SecurityPolicyViolation(
                "display protection purge occurred during workspace mutation".to_owned(),
            ));
        }
        if docs_state.workspace_switch_epoch != initial_switch_epoch {
            return Err(DesktopError::SessionLocked(
                "workspace switched or purged during workspace mutation".to_owned(),
            ));
        }
        Ok(())
    }

    /// Closes and purges any open decrypted Rust document sessions matching
    /// `(workspace_id, resource_id)` and fires all registered per-document close hooks
    /// strictly after releasing `active_documents`.
    pub(crate) fn close_document_sessions_for_resource(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) -> usize {
        let matching_docs: Vec<(Uuid, ActiveDocumentSession)> = {
            let mut docs_state = lock_unpoisoned(&self.active_documents);
            let matching_ids: Vec<Uuid> = docs_state
                .docs
                .iter()
                .filter(|(_, doc)| {
                    doc.summary.workspace_id == workspace_id
                        && doc.summary.resource_id == resource_id
                })
                .map(|(id, _)| *id)
                .collect();
            let mut removed = Vec::with_capacity(matching_ids.len());
            for doc_id in matching_ids {
                if let Some(doc) = docs_state.docs.remove(&doc_id) {
                    removed.push((doc_id, doc));
                }
            }
            removed
        };

        let closed_count = matching_docs.len();
        for (doc_id, doc_session) in matching_docs {
            let _ = doc_session.purge_and_close();
            drop(doc_session);
            let _ = self.notify_document_closed(doc_id);
        }
        closed_count
    }

    /// Closes and purges all open decrypted Rust document sessions in `workspace_id` whose
    /// virtual path (in `summary` or inner `DocumentMetadata`) OR `opaque_blob_id` matches
    /// any entry in `deleted_files`, then fires all registered per-document close hooks
    /// (`EditorRuntimeManager`, `EditorIoService`, `LokBridgeManager`, `Viewer`, `Watermark`)
    /// strictly AFTER releasing `active_documents`, and returns the closed count alongside
    /// the opaque `resource_id`s of all closed active document sessions for post-commit
    /// local `.vdraft` cleanup.
    #[allow(clippy::used_underscore_binding)]
    pub(crate) fn close_document_sessions_for_paths_returning_resources(
        &self,
        workspace_id: &str,
        deleted_files: &[(String, String)],
    ) -> (usize, Vec<String>) {
        if deleted_files.is_empty() {
            return (0, Vec::new());
        }
        let deleted_paths: BTreeSet<&str> = deleted_files
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        let deleted_blobs: BTreeSet<&str> = deleted_files
            .iter()
            .map(|(_, blob_id)| blob_id.as_str())
            .collect();

        let matching_docs: Vec<(Uuid, ActiveDocumentSession)> = {
            let mut docs_state = lock_unpoisoned(&self.active_documents);
            let matching_ids: Vec<Uuid> = docs_state
                .docs
                .iter()
                .filter(|(_, doc)| {
                    if doc.summary.workspace_id != workspace_id {
                        return false;
                    }
                    deleted_paths.contains(doc.summary.virtual_path.as_str())
                        || deleted_blobs.contains(doc.summary.opaque_blob_id.as_str())
                        || doc
                            ._metadata_handle
                            .with_lock(|meta| deleted_paths.contains(meta.virtual_path.as_str()))
                })
                .map(|(id, _)| *id)
                .collect();
            let mut removed = Vec::with_capacity(matching_ids.len());
            for doc_id in matching_ids {
                if let Some(doc) = docs_state.docs.remove(&doc_id) {
                    removed.push((doc_id, doc));
                }
            }
            removed
        };

        let closed_count = matching_docs.len();
        let mut closed_resources = Vec::with_capacity(closed_count);
        for (doc_id, doc_session) in matching_docs {
            closed_resources.push(doc_session.summary.resource_id.clone());
            let _ = doc_session.purge_and_close();
            drop(doc_session);
            let _ = self.notify_document_closed(doc_id);
        }
        (closed_count, closed_resources)
    }

    /// Synchronizes `virtual_path` and `original_filename` on any open
    /// [`ActiveDocumentSession`] matching `workspace_id` and a source path in `renames`
    /// while strictly enforcing canonical lock order (`session` -> `active_documents`),
    /// then notifies registered subsystem path-sync hooks (such as [`EditorRuntimeManager`])
    /// strictly AFTER releasing locks.
    ///
    /// Updates both `summary` and the inner [`DocumentMetadata`] inside `_metadata_handle`
    /// so subsequent saves or key rotations always write to the renamed/moved virtual path
    /// and never resurrect stale paths.
    #[allow(clippy::used_underscore_binding)]
    pub(crate) fn sync_open_document_paths_for_session(
        &self,
        expected_session_id: Uuid,
        workspace_id: &str,
        renames: &[(String, String)],
    ) -> Result<usize, DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired while syncing open document paths".to_owned(),
                    ));
                }
            }
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "desktop session ended while syncing open document paths".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "TOTP verification required while syncing open document paths".to_owned(),
                ));
            }
            _ => {
                return Err(DesktopError::SessionLocked(
                    "desktop session changed or locked while syncing open document paths"
                        .to_owned(),
                ));
            }
        }

        if renames.is_empty() {
            return Ok(0);
        }

        let rename_map: BTreeMap<&str, &str> = renames
            .iter()
            .map(|(old_path, new_path)| (old_path.as_str(), new_path.as_str()))
            .collect();

        let synced_docs: Vec<(Uuid, String, String)> = {
            let mut docs_state = lock_unpoisoned(&self.active_documents);
            let mut synced = Vec::new();
            for (&doc_id, doc) in &mut docs_state.docs {
                if doc.summary.workspace_id != workspace_id {
                    continue;
                }
                let matched_new_path = rename_map
                    .get(doc.summary.virtual_path.as_str())
                    .copied()
                    .or_else(|| {
                        doc._metadata_handle
                            .with_lock(|meta| rename_map.get(meta.virtual_path.as_str()).copied())
                    });
                let Some(new_path) = matched_new_path else {
                    continue;
                };
                let new_leaf = new_path
                    .rsplit('/')
                    .next()
                    .filter(|seg| !seg.is_empty())
                    .unwrap_or(new_path);
                new_path.clone_into(&mut doc.summary.virtual_path);
                new_leaf.clone_into(&mut doc.summary.original_filename);
                doc._metadata_handle.with_lock(|meta| {
                    new_path.clone_into(&mut meta.virtual_path);
                    new_leaf.clone_into(&mut meta.original_filename);
                });
                synced.push((doc_id, new_path.to_owned(), new_leaf.to_owned()));
            }
            synced
        };
        drop(slot);

        let updated_count = synced_docs.len();
        for (doc_id, new_path, new_leaf) in synced_docs {
            self.notify_document_path_synced(doc_id, &new_path, &new_leaf);
        }
        Ok(updated_count)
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
        commit: SavedDocumentCommit,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        self.commit_saved_document_state_with_continuity(
            expected_session_id,
            document_session_id,
            initial_switch_epoch,
            None,
            None,
            commit,
        )
    }

    /// Atomically installs updated saved-document state while enforcing sandbox posture,
    /// display-capture protection, `initial_display_guard.failure_epoch()`, and
    /// `display_protection_purge_epoch` continuity under canonical lock order.
    #[allow(
        clippy::used_underscore_binding,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    pub(crate) fn commit_saved_document_state_with_continuity(
        &self,
        expected_session_id: Uuid,
        document_session_id: Uuid,
        initial_switch_epoch: u64,
        initial_display_purge_epoch: Option<u64>,
        initial_display_guard: Option<&(Arc<DisplayProtectionManager>, u64)>,
        mut commit: SavedDocumentCommit,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        if let Err(err) = self.ensure_sandbox_allowed() {
            commit.plaintext.purge();
            return Err(err);
        }
        if let Err(err) = self.ensure_display_capture_protection_for_document_access() {
            commit.plaintext.purge();
            return Err(err);
        }
        if let Some((mgr, initial_failure_epoch)) = initial_display_guard
            && (mgr.ensure_sensitive_document_access_allowed().is_err()
                || mgr.failure_epoch() != *initial_failure_epoch)
        {
            commit.plaintext.purge();
            return Err(DesktopError::SecurityPolicyViolation(
                "display-capture protection changed before committing saved document state"
                    .to_owned(),
            ));
        }

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    commit.plaintext.purge();
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired before committing saved document state".to_owned(),
                    ));
                }
            }
            _ => {
                commit.plaintext.purge();
                return Err(DesktopError::SessionLocked(
                    "session changed or locked before committing saved document state".to_owned(),
                ));
            }
        }

        let mut docs_state = lock_unpoisoned(&self.active_documents);
        if docs_state.workspace_switch_epoch != initial_switch_epoch {
            commit.plaintext.purge();
            return Err(DesktopError::SessionLocked(
                "workspace switched before committing saved document state".to_owned(),
            ));
        }
        if let Some(expected_purge_epoch) = initial_display_purge_epoch
            && docs_state.display_protection_purge_epoch != expected_purge_epoch
        {
            commit.plaintext.purge();
            return Err(DesktopError::SecurityPolicyViolation(
                "display-capture protection purge occurred before committing saved document state"
                    .to_owned(),
            ));
        }
        let Some(doc) = docs_state.docs.get_mut(&document_session_id) else {
            commit.plaintext.purge();
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if now >= doc.summary.claim_expires_at || now >= commit.claim_expires_at {
            commit.plaintext.purge();
            let expired_doc = docs_state.docs.remove(&document_session_id);
            drop(docs_state);
            drop(slot);
            if let Some(doc_session) = expired_doc {
                let _ = doc_session.purge_and_close();
                drop(doc_session);
                let _ = self.notify_document_closed(document_session_id);
            }
            return Err(DesktopError::CapabilityDenied(
                "document capability claim expired before committing saved document state"
                    .to_owned(),
            ));
        }

        doc.blob_version = commit.blob_version;
        doc.is_workspace_wrapped = commit.is_workspace_wrapped;
        doc.wrapped_wk_version = commit.wrapped_wk_version;
        if let Some(ref mut digest) = doc.last_persisted_draft_sha256 {
            digest.zeroize();
        }
        doc.last_persisted_draft_sha256 = None;
        doc.last_persisted_editor_revision = None;
        doc.save_commit_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        doc.summary.opaque_blob_id = commit.opaque_blob_id;
        doc.summary.key_version = commit.key_version;
        doc.summary.cipher_suite = commit.cipher_suite;
        doc.summary.key_wrapping_mode = Some(if commit.is_workspace_wrapped {
            "workspace_wrapped".to_owned()
        } else {
            "restricted_device_envelopes".to_owned()
        });
        doc.summary.wk_version = commit.wrapped_wk_version;
        doc.summary
            .virtual_path
            .clone_from(&commit.metadata.virtual_path);
        doc.summary
            .original_filename
            .clone_from(&commit.metadata.original_filename);
        doc.summary.document_version = commit.metadata.version;
        doc.summary.plaintext_bytes = commit.plaintext_bytes;
        doc.summary.plaintext_sha256 = commit.plaintext_sha256;
        doc.summary.modified_at = commit.metadata.modified_at;
        doc.summary.claim_expires_at = commit.claim_expires_at;
        if let Some(claim_update) = commit.claim_update {
            doc.summary.claim_id = claim_update.claim_id;
            doc.summary.server_key_id = claim_update.server_key_id;
            doc.summary.watermark_required = claim_update.watermark_required;
            doc.summary.watermark_label = claim_update.watermark_label;
        }

        // Immediately scrub superseded metadata & plaintext before replacing handles.
        doc._metadata_handle.purge_now();
        doc._plaintext_handle.purge_now();
        doc._metadata_handle = doc.doc_registry.register_secret(commit.metadata);
        doc._plaintext_handle = doc.doc_registry.register_secret(commit.plaintext);

        Ok(doc.summary.clone())
    }

    /// Atomically replaces the in-memory metadata, capability claim, swap-pinned plaintext,
    /// `opaque_blob_id`, `key_version`, `wk_version`, and `blob_version` of an open
    /// [`ActiveDocumentSession`] in place after fetching the latest live server version
    /// (`reload_document_session`), while purging superseded handles, clearing cached draft
    /// state, and advancing `save_commit_epoch`.
    #[allow(
        clippy::used_underscore_binding,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    pub(crate) fn commit_reloaded_document_state(
        &self,
        expected_session_id: Uuid,
        document_session_id: Uuid,
        initial_switch_epoch: u64,
        initial_display_purge_epoch: u64,
        initial_display_guard: Option<&(Arc<DisplayProtectionManager>, u64)>,
        mut commit: ReloadedDocumentCommit,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        if let Err(err) = self.ensure_sandbox_allowed() {
            commit.plaintext.purge();
            return Err(err);
        }
        if let Err(err) = self.ensure_display_capture_protection_for_document_access() {
            commit.plaintext.purge();
            return Err(err);
        }
        if let Some((mgr, initial_failure_epoch)) = initial_display_guard
            && (mgr.ensure_sensitive_document_access_allowed().is_err()
                || mgr.failure_epoch() != *initial_failure_epoch)
        {
            commit.plaintext.purge();
            return Err(DesktopError::SecurityPolicyViolation(
                "display-capture protection changed before committing reloaded document state"
                    .to_owned(),
            ));
        }

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } if *session_id == expected_session_id => {
                if now >= *access_expires_at {
                    commit.plaintext.purge();
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired before committing reloaded document state"
                            .to_owned(),
                    ));
                }
            }
            _ => {
                commit.plaintext.purge();
                return Err(DesktopError::SessionLocked(
                    "session changed or locked before committing reloaded document state"
                        .to_owned(),
                ));
            }
        }

        let mut docs_state = lock_unpoisoned(&self.active_documents);
        if docs_state.workspace_switch_epoch != initial_switch_epoch {
            commit.plaintext.purge();
            return Err(DesktopError::SessionLocked(
                "workspace switched before committing reloaded document state".to_owned(),
            ));
        }
        if docs_state.display_protection_purge_epoch != initial_display_purge_epoch {
            commit.plaintext.purge();
            return Err(DesktopError::SecurityPolicyViolation(
                "display-capture protection purge occurred before committing reloaded document state"
                    .to_owned(),
            ));
        }
        let Some(doc) = docs_state.docs.get_mut(&document_session_id) else {
            commit.plaintext.purge();
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if now >= commit.claim_expires_at {
            commit.plaintext.purge();
            return Err(DesktopError::CapabilityDenied(
                "fresh document capability claim expired before committing reloaded state"
                    .to_owned(),
            ));
        }

        doc.blob_version = commit.blob_version;
        doc.is_workspace_wrapped = commit.is_workspace_wrapped;
        doc.wrapped_wk_version = commit.wrapped_wk_version;
        if let Some(ref mut digest) = doc.last_persisted_draft_sha256 {
            digest.zeroize();
        }
        doc.last_persisted_draft_sha256 = None;
        doc.last_persisted_editor_revision = None;
        doc.save_commit_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        doc.summary.opaque_blob_id = commit.opaque_blob_id;
        doc.summary.key_version = commit.key_version;
        doc.summary.cipher_suite = commit.cipher_suite;
        doc.summary.claim_id = commit.claim_id;
        doc.summary.server_key_id = commit.server_key_id;
        doc.summary.access_mode = commit.access_mode;
        doc.summary.watermark_required = commit.watermark_required;
        doc.summary.watermark_label = commit.watermark_label;
        doc.summary.key_wrapping_mode = Some(if commit.is_workspace_wrapped {
            "workspace_wrapped".to_owned()
        } else {
            "restricted_device_envelopes".to_owned()
        });
        doc.summary.wk_version = commit.wrapped_wk_version;
        doc.summary
            .virtual_path
            .clone_from(&commit.metadata.virtual_path);
        doc.summary
            .original_filename
            .clone_from(&commit.metadata.original_filename);
        doc.summary.mime_hint.clone_from(&commit.metadata.mime_hint);
        doc.summary.document_version = commit.metadata.version;
        doc.summary.plaintext_bytes = commit.plaintext_bytes;
        doc.summary.plaintext_sha256 = commit.plaintext_sha256;
        doc.summary.created_at = commit.metadata.created_at;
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
    // Encrypted Draft Autosave & Recovery State Helpers (#189)
    // -----------------------------------------------------------------------

    /// Returns the shared monotonic `logout_epoch` counter incremented inside [`Self::logout`]
    /// strictly before user drafts are wiped (`H-1`).
    #[must_use]
    pub(crate) fn logout_epoch_handle(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.logout_epoch)
    }

    /// Returns `true` iff the desktop session is currently in `SessionSlot::Locked` for `user_id`
    /// (used to distinguish idle-lock, which preserves `.vdraft`, from logout/user-switch, which
    /// must delete any zombie `.vdraft` written mid-logout).
    #[must_use]
    pub(crate) fn is_session_locked_for_user(&self, user_id: &UserId) -> bool {
        matches!(
            &*lock_unpoisoned(&self.session),
            SessionSlot::Locked { user_id: locked_uid, .. } if locked_uid == user_id.as_str()
        )
    }

    /// Returns the per-document async mutex serializing concurrent draft saves for
    /// `document_session_id` (`M-1`).
    pub(crate) fn draft_save_lock_for_document(
        &self,
        document_session_id: Uuid,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, DesktopError> {
        lock_unpoisoned(&self.active_documents)
            .docs
            .get(&document_session_id)
            .map(|doc| Arc::clone(&doc.draft_save_lock))
            .ok_or(DesktopError::DocumentSessionNotFound(document_session_id))
    }

    /// Snapshots `(opaque_blob_id, document_version, key_version, last_persisted_editor_revision,
    /// save_commit_epoch)` for `document_session_id` so `save_document_draft_inner` can detect a
    /// concurrent Full Save or newer draft revision strictly before writing `.vdraft` (`M-1`).
    pub(crate) fn document_draft_state_snapshot(
        &self,
        document_session_id: Uuid,
    ) -> Result<(String, u64, u32, Option<u64>, u64), DesktopError> {
        lock_unpoisoned(&self.active_documents)
            .docs
            .get(&document_session_id)
            .map(|doc| {
                (
                    doc.summary.opaque_blob_id.clone(),
                    doc.summary.document_version,
                    doc.summary.key_version,
                    doc.last_persisted_editor_revision,
                    doc.save_commit_epoch
                        .load(std::sync::atomic::Ordering::SeqCst),
                )
            })
            .ok_or(DesktopError::DocumentSessionNotFound(document_session_id))
    }

    /// Updates (or zeroizes and clears) the cached `plaintext_sha256` and
    /// `last_persisted_editor_revision` of the last persisted local encrypted draft for
    /// `document_session_id`, and clears any cached state on all sibling open sessions sharing
    /// the same `(workspace_id, resource_id)` so multi-session autosave never falsely skips
    /// persistence when another session overwrote `.vdraft` on disk.
    pub(crate) fn set_last_persisted_draft_state(
        &self,
        document_session_id: Uuid,
        sha256: Option<[u8; 32]>,
        editor_revision: Option<u64>,
    ) {
        let mut docs_state = lock_unpoisoned(&self.active_documents);
        let target_key = docs_state.docs.get(&document_session_id).map(|doc| {
            (
                doc.summary.workspace_id.clone(),
                doc.summary.resource_id.clone(),
            )
        });
        if let Some((ref ws_id, ref res_id)) = target_key {
            for (&other_id, other_doc) in &mut docs_state.docs {
                if other_id != document_session_id
                    && other_doc.summary.workspace_id == *ws_id
                    && other_doc.summary.resource_id == *res_id
                {
                    if let Some(ref mut prev) = other_doc.last_persisted_draft_sha256 {
                        prev.zeroize();
                    }
                    other_doc.last_persisted_draft_sha256 = None;
                    other_doc.last_persisted_editor_revision = None;
                }
            }
        }
        if let Some(doc) = docs_state.docs.get_mut(&document_session_id) {
            if let Some(ref mut prev) = doc.last_persisted_draft_sha256 {
                prev.zeroize();
            }
            doc.last_persisted_draft_sha256 = sha256;
            doc.last_persisted_editor_revision = editor_revision;
        }
    }

    /// Zeroizes and clears `last_persisted_draft_sha256` and `last_persisted_editor_revision`
    /// and advances `save_commit_epoch` on every open document session matching
    /// `(workspace_id, resource_id)` (called after discard, save, or delete).
    pub(crate) fn clear_last_persisted_draft_sha256_for_resource(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) {
        let mut docs_state = lock_unpoisoned(&self.active_documents);
        for doc in docs_state.docs.values_mut() {
            if doc.summary.workspace_id == workspace_id && doc.summary.resource_id == resource_id {
                if let Some(ref mut prev) = doc.last_persisted_draft_sha256 {
                    prev.zeroize();
                }
                doc.last_persisted_draft_sha256 = None;
                doc.last_persisted_editor_revision = None;
                doc.save_commit_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    /// Best-effort deletes the local `.vdraft` file for `(user_id, device_id, workspace_id,
    /// resource_id)` and clears any cached `last_persisted_draft_sha256` for that resource.
    ///
    /// Logs strictly opaque identifiers on error and NEVER propagates a cleanup failure so
    /// already-committed saves and workspace deletions are never failed.
    pub(crate) fn delete_local_draft_best_effort(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> bool {
        self.clear_last_persisted_draft_sha256_for_resource(
            workspace_id.as_str(),
            resource_id.as_str(),
        );
        match self
            .draft_store
            .delete_draft(user_id, device_id, workspace_id, resource_id)
        {
            Ok(removed) => removed,
            Err(err) => {
                tracing::warn!(
                    user_id = %user_id,
                    device_id = %device_id,
                    workspace_id = %workspace_id,
                    resource_id = %resource_id,
                    error_code = err.ipc_code(),
                    "best-effort local encrypted draft cleanup failed"
                );
                false
            }
        }
    }

    /// Non-blocking async variant of [`Self::delete_local_draft_best_effort`]: immediately clears
    /// cached draft state & advances `save_commit_epoch`, then executes `EncryptedDraftStore::delete_draft`
    /// on `tokio::task::spawn_blocking` while respecting `logout_epoch` (zero blocking `std::fs`
    /// I/O on Tokio worker threads).
    pub(crate) async fn delete_local_draft_async_best_effort(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        expected_logout_epoch: u64,
    ) -> bool {
        self.clear_last_persisted_draft_sha256_for_resource(
            workspace_id.as_str(),
            resource_id.as_str(),
        );
        let draft_store = Arc::clone(&self.draft_store);
        let logout_epoch = Arc::clone(&self.logout_epoch);
        let uid = user_id.clone();
        let dev_id = device_id.clone();
        let ws_id = workspace_id.clone();
        let res_id = resource_id.clone();

        tokio::task::spawn_blocking(move || {
            if logout_epoch.load(std::sync::atomic::Ordering::SeqCst) != expected_logout_epoch {
                return false;
            }
            match draft_store.delete_draft(&uid, &dev_id, &ws_id, &res_id) {
                Ok(removed) => removed,
                Err(err) => {
                    tracing::warn!(
                        user_id = %uid,
                        device_id = %dev_id,
                        workspace_id = %ws_id,
                        resource_id = %res_id,
                        error_code = err.ipc_code(),
                        "best-effort async local encrypted draft cleanup failed"
                    );
                    false
                }
            }
        })
        .await
        .unwrap_or(false)
    }

    /// Best-effort deletes ALL local `.vdraft` files matching `(user_id, workspace_id,
    /// resource_id)` across all enrolled devices on this host and clears cached draft state.
    pub(crate) fn delete_local_drafts_for_resource_all_devices_best_effort(
        &self,
        user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> usize {
        self.clear_last_persisted_draft_sha256_for_resource(
            workspace_id.as_str(),
            resource_id.as_str(),
        );
        match self
            .draft_store
            .delete_drafts_for_user_resource_all_devices(user_id, workspace_id, resource_id)
        {
            Ok(removed) => removed,
            Err(err) => {
                tracing::warn!(
                    user_id = %user_id,
                    workspace_id = %workspace_id,
                    resource_id = %resource_id,
                    error_code = err.ipc_code(),
                    "best-effort multi-device local encrypted draft cleanup failed"
                );
                0
            }
        }
    }

    /// Returns the identifiers of all currently open `Editable` Rust document sessions
    /// (used by bounded pre-lock best-effort draft flushing).
    #[must_use]
    pub(crate) fn open_editable_document_session_ids(&self) -> Vec<Uuid> {
        lock_unpoisoned(&self.active_documents)
            .docs
            .iter()
            .filter(|(_, doc)| doc.summary.access_mode == CapabilityAccessMode::Editable)
            .map(|(id, _)| *id)
            .collect()
    }

    fn resolve_bound_draft_device_id(
        explicit_clean: Option<&str>,
        bound_vault_dev: Option<&DeviceId>,
        active_device_id: Option<&str>,
        session_handle: &SharedSecretHandle<LocalSession>,
    ) -> Result<DeviceId, DesktopError> {
        let bound_active_dev = active_device_id
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(DeviceId::new)
            .transpose()?
            .or_else(|| {
                session_handle.with_lock(|sess| {
                    sess.active_device_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|raw| !raw.is_empty())
                        .and_then(|raw| DeviceId::new(raw).ok())
                })
            });

        if let Some(raw_dev) = explicit_clean {
            let req_dev = DeviceId::new(raw_dev)?;
            if let Some(cached_dev) = bound_vault_dev
                && req_dev != *cached_dev
            {
                return Err(DesktopError::VaultLocked(format!(
                    "local vault is not unlocked for device `{req_dev}`"
                )));
            }
            if let Some(ref active_dev) = bound_active_dev
                && req_dev != *active_dev
            {
                return Err(DesktopError::InvalidInput(format!(
                    "requested device_id `{req_dev}` does not match active session device"
                )));
            }
            Ok(req_dev)
        } else if let Some(cached_dev) = bound_vault_dev {
            Ok(cached_dev.clone())
        } else if let Some(active_dev) = bound_active_dev {
            Ok(active_dev)
        } else {
            session_handle.with_lock(|sess| resolve_device_id(sess, None))
        }
    }

    /// Resolves the active authenticated `(session_id, user_id, device_id)` and optional live
    /// RAM-only `unlocked_vault` handle for local draft listing/discarding/restoring.
    ///
    /// Enforces display-capture protection, sandbox posture, strict access-token expiry, and
    /// optional `expected_session_id` without requiring the local device vault to be unlocked
    /// or requiring fresh TOTP step-up.
    pub(crate) fn resolve_active_draft_identity(
        &self,
        expected_session_id: Option<Uuid>,
        explicit_device_id: Option<&str>,
    ) -> Result<ActiveDraftIdentity, DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;
        self.ensure_sandbox_allowed()?;

        let explicit_clean = explicit_device_id
            .map(str::trim)
            .filter(|raw| !raw.is_empty());

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before accessing local drafts".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to access local drafts".to_owned(),
            )),
            SessionSlot::Authenticated {
                handle,
                user_id,
                session_id,
                access_expires_at,
                active_device_id,
                unlocked_vault,
                ..
            } => {
                if let Some(expected) = expected_session_id
                    && *session_id != expected
                {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed; draft operation rejected".to_owned(),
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

                let uid = UserId::new(user_id)?;
                let bound_vault_dev =
                    unlocked_vault
                        .as_ref()
                        .and_then(|(cached_dev, vault_handle)| {
                            (!vault_handle.is_purged()).then_some(cached_dev)
                        });
                let device_id = Self::resolve_bound_draft_device_id(
                    explicit_clean,
                    bound_vault_dev,
                    active_device_id.as_deref(),
                    handle,
                )?;

                let matching_vault = unlocked_vault.as_ref().and_then(|(cached_dev, h)| {
                    if *cached_dev == device_id && !h.is_purged() {
                        Some(h.clone())
                    } else {
                        None
                    }
                });

                Ok(ActiveDraftIdentity {
                    active_session_id: *session_id,
                    user_id: uid,
                    device_id,
                    unlocked_vault: matching_vault,
                })
            }
        }
    }

    /// Validates an active `Editable` document session and RAM-unlocked local device vault for
    /// quiet background draft autosave in canonical lock order (`session` -> `active_documents`).
    ///
    /// Enforces display-capture protection, sandbox posture, `expected_session_id`, access-token
    /// expiry, capability-claim expiry, `CapabilityAccessMode::Editable`, and RAM-unlocked vault,
    /// while intentionally NOT requiring fresh TOTP step-up so quiet autosaves never interrupt
    /// typing.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn prepare_editable_document_for_draft(
        &self,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
    ) -> Result<EditableDraftSessionContext, DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;
        self.ensure_sandbox_allowed()?;

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        let (active_session_id, user_id, device_id, vault_handle) = match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "no active desktop session; log in first".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "complete TOTP verification before saving encrypted drafts".to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session is locked; re-authenticate before saving drafts".to_owned(),
                ));
            }
            SessionSlot::Authenticated {
                user_id,
                session_id,
                access_expires_at,
                unlocked_vault,
                ..
            } => {
                if let Some(expected) = expected_session_id
                    && *session_id != expected
                {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed; draft autosave rejected".to_owned(),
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
                let Some((cached_dev, vault_h)) = unlocked_vault else {
                    return Err(DesktopError::VaultLocked(
                        "local vault is locked; unlock Veil before saving encrypted drafts"
                            .to_owned(),
                    ));
                };
                if vault_h.is_purged() {
                    return Err(DesktopError::VaultLocked(
                        "local vault is locked; unlock Veil before saving encrypted drafts"
                            .to_owned(),
                    ));
                }
                (
                    *session_id,
                    UserId::new(user_id)?,
                    cached_dev.clone(),
                    vault_h.clone(),
                )
            }
        };

        let mut docs_state = lock_unpoisoned(&self.active_documents);
        let Some(doc) = docs_state.docs.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if doc.summary.access_mode != CapabilityAccessMode::Editable {
            return Err(DesktopError::CapabilityDenied(
                "document session is view-only; saving local encrypted drafts is forbidden"
                    .to_owned(),
            ));
        }
        if now >= doc.summary.claim_expires_at {
            let expired_doc = docs_state.docs.remove(&document_session_id);
            drop(docs_state);
            drop(slot);
            if let Some(doc_session) = expired_doc {
                let _ = doc_session.purge_and_close();
                drop(doc_session);
                let _ = self.notify_document_closed(document_session_id);
            }
            return Err(DesktopError::CapabilityDenied(
                "document capability claim has expired; re-open the document before saving drafts"
                    .to_owned(),
            ));
        }

        Ok(EditableDraftSessionContext {
            active_session_id,
            user_id,
            device_id,
            vault_handle,
            summary: doc.summary.clone(),
            last_persisted_draft_sha256: doc.last_persisted_draft_sha256,
            last_persisted_editor_revision: doc.last_persisted_editor_revision,
            save_commit_epoch: Arc::clone(&doc.save_commit_epoch),
            initial_save_commit_epoch: doc
                .save_commit_epoch
                .load(std::sync::atomic::Ordering::SeqCst),
            initial_switch_epoch: docs_state.workspace_switch_epoch,
            initial_display_purge_epoch: docs_state.display_protection_purge_epoch,
        })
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
    #[allow(clippy::too_many_lines)]
    pub fn purge_documents_for_display_protection_loss(&self) -> PurgeSummary {
        let now = self.now();
        // Check leaf mutex BEFORE acquiring `session` -> `active_documents` so we preserve
        // strict lock hierarchy and skip touching the session handle/token entirely when
        // no active edit leases are tracked.
        let has_active_heartbeats = self.edit_leases.active_heartbeat_count() > 0;
        let (drained, purged_vault, live_session_release_ctx) = {
            // Canonical lock order: `session` -> `active_documents`.
            let mut session_guard = lock_unpoisoned(&self.session);
            let (vault_to_purge, release_ctx) = match &mut *session_guard {
                SessionSlot::Authenticated {
                    session_id,
                    access_expires_at,
                    handle,
                    unlocked_vault,
                    ..
                } => {
                    let taken_vault = unlocked_vault.take();
                    let ctx = if has_active_heartbeats
                        && taken_vault.is_some()
                        && now < *access_expires_at
                        && !handle.is_purged()
                    {
                        Some((*session_id, handle.clone()))
                    } else {
                        None
                    };
                    (taken_vault, ctx)
                }
                _ => (None, None),
            };
            let mut docs = lock_unpoisoned(&self.active_documents);
            docs.display_protection_purge_epoch =
                docs.display_protection_purge_epoch.saturating_add(1);
            let drained = drain_active_documents_locked(&mut docs);
            (drained, vault_to_purge, release_ctx)
        };

        // Synchronously cancel all heartbeats and pre-sign single-use `DELETE .../edit-lease`
        // DPoP proofs BEFORE synchronously zeroizing `vault_handle` so ZERO private key bytes
        // survive past this function while still releasing active leases on `veil-server`.
        let taken_leases = self.edit_leases.cancel_all_and_take_unique_resources();
        let mut presigned_releases = Vec::new();
        if !taken_leases.is_empty()
            && let (Some((dev_id, vault_handle)), Some((active_sid, session_handle))) =
                (&purged_vault, &live_session_release_ctx)
            && !vault_handle.is_purged()
            && !session_handle.is_purged()
        {
            let dpop_api = self.api_client_for_keypair(dev_id, vault_handle);
            session_handle.with_lock(|s| {
                if s.is_purged() || s.access_token.is_empty() {
                    return;
                }
                for (lease_sid, ws_id, res_id) in taken_leases {
                    if lease_sid != *active_sid {
                        continue;
                    }
                    if let Ok(presigned) =
                        dpop_api.presign_release_edit_lease(&s.access_token, &ws_id, &res_id)
                    {
                        presigned_releases.push(presigned);
                    }
                }
            });
        }

        // UNCONDITIONALLY zeroize the device keypair synchronously BEFORE returning.
        let mut summary = self.purge_drained_documents(drained);
        if let Some((_, vault_handle)) = purged_vault {
            vault_handle.purge_now();
            summary.purged_secret_targets = summary.purged_secret_targets.saturating_add(1);
        }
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

        if let Some((_, session_handle)) = live_session_release_ctx
            && !presigned_releases.is_empty()
            && !session_handle.is_purged()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            // H-2: Snapshot `purge_epoch` strictly BEFORE spawning so any concurrent
            // emergency RAM purge aborts this detached task instead of leaking it.
            let start_epoch = self.edit_leases.current_purge_epoch();
            let api = self.api.clone();
            let session_handle_for_task = session_handle.clone();
            let join = rt.spawn(async move {
                if session_handle_for_task.is_purged() {
                    return;
                }
                // M-5: Build HTTP requests synchronously inside `session_handle.with_lock`
                // so ZERO bare `SecretText` bearer copies exist across `.await`.
                let prepared_requests = session_handle_for_task.with_lock(|s| {
                    if s.is_purged() || s.access_token.is_empty() {
                        return Vec::new();
                    }
                    presigned_releases
                        .iter()
                        .filter_map(|item| {
                            api.prepare_presigned_release_edit_lease(&s.access_token, item)
                                .ok()
                        })
                        .collect::<Vec<_>>()
                });
                drop(presigned_releases);
                if prepared_requests.is_empty() {
                    return;
                }
                let deadline =
                    tokio::time::Instant::now() + crate::edit_lease::LEASE_RELEASE_TIMEOUT;
                let mut join_set = tokio::task::JoinSet::new();
                for req in prepared_requests {
                    let api_clone = api.clone();
                    join_set.spawn(async move {
                        let _ = api_clone
                            .execute_prepared_release_document_edit_lease(req)
                            .await;
                    });
                }
                let _ = tokio::time::timeout_at(deadline, async {
                    while join_set.join_next().await.is_some() {}
                })
                .await;
                join_set.abort_all();
            });
            let _ = self.edit_leases.track_pending_release_if_epoch(
                join.abort_handle(),
                start_epoch,
                session_handle.is_purged(),
            );
        }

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
            claim_expires_at: now + chrono::Duration::seconds(300),
            key_wrapping_mode: None,
            wk_version: None,
            edit_lease: None,
        };
        let active = ActiveDocumentSession {
            summary,
            blob_version: VersionToken::from_revision(1),
            is_workspace_wrapped: false,
            wrapped_wk_version: None,
            last_persisted_draft_sha256: None,
            last_persisted_editor_revision: None,
            draft_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            save_commit_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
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

fn parse_share_role(raw: &str) -> Result<&'static str, DesktopError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "viewer" => Ok("viewer"),
        "editor" => Ok("editor"),
        _ => Err(DesktopError::InvalidInput(
            "document share role must be \"viewer\" or \"editor\"".to_owned(),
        )),
    }
}

fn validate_shareable_resource_id(raw: &str) -> Result<ResourceId, DesktopError> {
    let resource_id = ResourceId::new(raw)?;
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(DesktopError::InvalidInput(format!(
            "resource_id `{}` is reserved for workspace manifests",
            resource_id.as_str()
        )));
    }
    Ok(resource_id)
}

fn to_access_grant_dto(assignment: &WorkspaceRoleAssignmentDto) -> DocumentAccessGrantDto {
    DocumentAccessGrantDto {
        user_id: assignment.user_id.clone(),
        role: assignment.role.clone(),
        granted_by: assignment.granted_by.clone(),
        granted_at: assignment.granted_at,
    }
}

pub(crate) fn map_dpop_missing_to_vault_locked(err: CliError) -> DesktopError {
    match &err {
        CliError::Server {
            status: 401, code, ..
        } if code == "DPOP_PROOF_MISSING" => DesktopError::VaultLocked(
            "server requires device proof-of-possession; unlock Veil to continue".to_owned(),
        ),
        CliError::Crypto(CryptoError::SecretPurged) => DesktopError::VaultLocked(
            "local vault keypair was purged; unlock Veil to continue".to_owned(),
        ),
        _ => DesktopError::from(err),
    }
}

fn snapshot_session_for_sharing(
    session_handle: &SharedSecretHandle<LocalSession>,
) -> Result<LocalSession, DesktopError> {
    session_handle.with_lock(|session| {
        if session.is_purged() || session.access_token.is_empty() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while managing document sharing".to_owned(),
            ));
        }
        Ok(session.clone())
    })
}

/// Minimum remaining TOTP step-up assertion lifetime (in seconds) required before
/// mutating roles in [`DesktopAppState::share_document_with_user`].
const SHARE_MIN_STEP_UP_REMAINING_SECS: i64 = 15;

/// Upper bound on paginated `GET /v1/users/{user_id}/devices/public-keys` pages fetched
/// during a single share operation before failing closed.
const MAX_RECIPIENT_DEVICE_KEY_PAGES: usize = 16;

fn workspace_role_rank(role: &str) -> u8 {
    match role.trim().to_ascii_lowercase().as_str() {
        "viewer" => 1,
        "editor" => 2,
        "admin" => 3,
        "owner" => 4,
        _ => 0,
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
            storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
            sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
            keystore_memory_lock_policy: MemoryLockPolicy::Required,
            pinned_capability_key_fingerprint: None,
            kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
            require_blob_commitments: false,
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
                passphrase: Some(SecretText::new("passphrase")),
            })
            .await
            .unwrap_err();
        assert!(matches!(list_err, DesktopError::NotAuthenticated(_)));

        let open_err = state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: veil_crypto::WorkspaceId::random().as_str().to_owned(),
                resource_id: "res_001".to_owned(),
                device_id: Some("dev_01".to_owned()),
                passphrase: Some(SecretText::new("passphrase")),
                read_only: false,
                skip_edit_lease: false,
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

    fn env_lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn storage_backend_config_parses_and_builds_all_five_backends_and_redacts_secrets() {
        let tmp = tempdir().unwrap();
        let sync_dir = tmp.path().join("nextcloud-sync");
        fs::create_dir_all(&sync_dir).unwrap();
        let sync_str = sync_dir.to_string_lossy().into_owned();

        // 0. Bare default startup (no backend or WebDAV env vars): boots cleanly as unconfigured `nextcloud`.
        let bare_cfg =
            DesktopRuntimeConfig::from_env_lookup(env_lookup(&[]), tmp.path().join("cfg-bare"))
                .unwrap();
        assert_eq!(bare_cfg.storage_backend.kind(), "nextcloud");
        assert!(matches!(
            bare_cfg.storage_backend.build_storage_backend(None),
            Err(DesktopError::Config(_))
        ));
        let bare_state = DesktopAppState::new(bare_cfg).unwrap();
        let bare_status = bare_state.app_status();
        assert_eq!(bare_status.storage_backend, "nextcloud");
        assert!(!bare_status.storage_configured);
        assert!(!bare_status.sync_root_configured);

        // 1a. Direct Nextcloud WebDAV (Basic App Password, HTTPS default, with secret redaction check)
        let nc_app_pass = "NC_APP_PASSWORD_SECRET_CANARY_11111";
        let nc_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "nextcloud"),
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com/nextcloud"),
                ("VEIL_NEXTCLOUD_USER", "alice"),
                ("VEIL_NEXTCLOUD_APP_PASSWORD", nc_app_pass),
                ("VEIL_NEXTCLOUD_ROOT_PATH", "VeilVault"),
            ]),
            tmp.path().join("cfg-nc-basic"),
        )
        .unwrap();
        assert_eq!(nc_cfg.storage_backend.kind(), "nextcloud");
        let nc_dbg = format!("{:?}", nc_cfg.storage_backend);
        assert!(nc_dbg.contains("[REDACTED]"));
        assert!(!nc_dbg.contains(nc_app_pass));
        let nc_backend = nc_cfg.storage_backend.build_storage_backend(None).unwrap();
        assert_eq!(nc_backend.mounted_workspaces().await.unwrap().len(), 0);
        let nc_state = DesktopAppState::new(nc_cfg).unwrap();
        let nc_status = nc_state.app_status();
        assert_eq!(nc_status.storage_backend, "nextcloud");
        assert!(nc_status.storage_configured);
        assert!(!nc_status.sync_root_configured);
        assert_eq!(
            nc_status.nextcloud_url,
            "https://cloud.example.com/nextcloud"
        );
        let nc_status_json = serde_json::to_string(&nc_status).unwrap();
        assert!(!nc_status_json.contains(nc_app_pass));
        assert!(!format!("{nc_state:?}").contains(nc_app_pass));

        // 1b. Direct Nextcloud WebDAV (Bearer Token, unset VEIL_STORAGE_BACKEND auto-detected)
        let nc_bearer = "NC_BEARER_TOKEN_SECRET_CANARY_22222";
        let nc_bearer_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                ("VEIL_NEXTCLOUD_USER", "bob"),
                ("VEIL_NEXTCLOUD_BEARER_TOKEN", nc_bearer),
            ]),
            tmp.path().join("cfg-nc-bearer"),
        )
        .unwrap();
        assert_eq!(nc_bearer_cfg.storage_backend.kind(), "nextcloud");
        let nc_bearer_dbg = format!("{:?}", nc_bearer_cfg.storage_backend);
        assert!(nc_bearer_dbg.contains("[REDACTED]"));
        assert!(!nc_bearer_dbg.contains(nc_bearer));
        let nc_bearer_backend = nc_bearer_cfg
            .storage_backend
            .build_storage_backend(None)
            .unwrap();
        assert_eq!(
            nc_bearer_backend.mounted_workspaces().await.unwrap().len(),
            0
        );
        let nc_bearer_state = DesktopAppState::new(nc_bearer_cfg).unwrap();
        let nc_bearer_status = nc_bearer_state.app_status();
        assert_eq!(nc_bearer_status.storage_backend, "nextcloud");
        assert!(nc_bearer_status.storage_configured);
        assert!(!nc_bearer_status.sync_root_configured);
        assert!(
            !serde_json::to_string(&nc_bearer_status)
                .unwrap()
                .contains(nc_bearer)
        );

        // 2. Opt-in Nextcloud Local (`nextcloud-local` and `nextcloud_local` alias)
        for local_kind in ["nextcloud-local", "nextcloud_local"] {
            let local_cfg = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", local_kind),
                    ("VEIL_SYNC_ROOT", &sync_str),
                ]),
                tmp.path().join(format!("cfg-{local_kind}")),
            )
            .unwrap();
            assert_eq!(local_cfg.storage_backend.kind(), "nextcloud-local");
            let local_backend = local_cfg
                .storage_backend
                .build_storage_backend(local_cfg.sync_root.as_deref())
                .unwrap();
            assert_eq!(local_backend.mounted_workspaces().await.unwrap().len(), 0);
            let local_state = DesktopAppState::new(local_cfg).unwrap();
            let local_status = local_state.app_status();
            assert_eq!(local_status.storage_backend, "nextcloud-local");
            assert!(local_status.storage_configured);
            assert!(local_status.sync_root_configured);
        }

        // 3. S3 (with secret redaction check)
        let s3_secret = "S3_SUPER_SECRET_ACCESS_KEY_99999";
        let s3_access = "AKIA_VEIL_TEST_KEY_ID_99999";
        let s3_session = "S3_SESSION_TOKEN_SECRET_99999";
        let s3_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "s3"),
                ("VEIL_S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com"),
                ("VEIL_S3_BUCKET", "veil-blind-vault-bucket"),
                ("VEIL_S3_REGION", "us-east-1"),
                ("VEIL_S3_ACCESS_KEY_ID", s3_access),
                ("VEIL_S3_SECRET_ACCESS_KEY", s3_secret),
                ("VEIL_S3_SESSION_TOKEN", s3_session),
                ("VEIL_S3_KEY_PREFIX", "tenant-a"),
                ("VEIL_S3_FORCE_PATH_STYLE", "true"),
            ]),
            tmp.path().join("cfg-s3"),
        )
        .unwrap();
        assert_eq!(s3_cfg.storage_backend.kind(), "s3");
        let s3_dbg = format!("{:?}", s3_cfg.storage_backend);
        assert!(!s3_dbg.contains(s3_secret));
        assert!(!s3_dbg.contains(s3_access));
        assert!(!s3_dbg.contains(s3_session));
        let s3_backend = s3_cfg.storage_backend.build_storage_backend(None).unwrap();
        assert_eq!(s3_backend.mounted_workspaces().await.unwrap().len(), 0);
        let s3_state = DesktopAppState::new(s3_cfg).unwrap();
        let s3_status = s3_state.app_status();
        assert_eq!(s3_status.storage_backend, "s3");
        assert!(s3_status.storage_configured);
        assert!(!s3_status.sync_root_configured);

        // 4. OneDrive (with secret redaction check)
        let od_token = "ONEDRIVE_BEARER_SECRET_TOKEN_77777";
        let od_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "onedrive"),
                ("VEIL_ONEDRIVE_BEARER_TOKEN", od_token),
                ("VEIL_ONEDRIVE_DRIVE_TARGET", "drive:b!12345"),
                ("VEIL_ONEDRIVE_ROOT_PATH", "/VeilVault"),
            ]),
            tmp.path().join("cfg-od"),
        )
        .unwrap();
        assert_eq!(od_cfg.storage_backend.kind(), "onedrive");
        let od_dbg = format!("{:?}", od_cfg.storage_backend);
        assert!(od_dbg.contains("[REDACTED]"));
        assert!(!od_dbg.contains(od_token));
        let od_backend = od_cfg.storage_backend.build_storage_backend(None).unwrap();
        assert_eq!(od_backend.mounted_workspaces().await.unwrap().len(), 0);
        let od_state = DesktopAppState::new(od_cfg).unwrap();
        let od_status = od_state.app_status();
        assert_eq!(od_status.storage_backend, "onedrive");
        assert!(od_status.storage_configured);
        assert!(!od_status.sync_root_configured);

        // 5. Google Drive (with secret redaction check + shared drive support)
        let gd_token = "GDRIVE_OAUTH_SECRET_TOKEN_88888";
        let gd_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "gdrive"),
                ("VEIL_GDRIVE_BEARER_TOKEN", gd_token),
                ("VEIL_GDRIVE_ROOT_MODE", "shared_drive"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0AM_VeilSharedDrive"),
                ("VEIL_GDRIVE_ROOT_FOLDER_ID", "1RootFolderId"),
            ]),
            tmp.path().join("cfg-gd"),
        )
        .unwrap();
        assert_eq!(gd_cfg.storage_backend.kind(), "gdrive");
        let gd_dbg = format!("{:?}", gd_cfg.storage_backend);
        assert!(gd_dbg.contains("[REDACTED]"));
        assert!(!gd_dbg.contains(gd_token));
        let gd_backend = gd_cfg.storage_backend.build_storage_backend(None).unwrap();
        assert_eq!(gd_backend.mounted_workspaces().await.unwrap().len(), 0);
        let gd_state = DesktopAppState::new(gd_cfg).unwrap();
        let gd_status = gd_state.app_status();
        assert_eq!(gd_status.storage_backend, "gdrive");
        assert!(gd_status.storage_configured);
        assert!(!gd_status.sync_root_configured);
    }

    #[test]
    fn storage_backend_config_fails_closed_on_unknown_missing_insecure_and_invalid_inputs() {
        let tmp = tempdir().unwrap();

        // Unknown backend
        let err = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[("VEIL_STORAGE_BACKEND", "dropbox")]),
            tmp.path().join("cfg"),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopError::Config(_)));

        // S3 missing required env
        assert!(matches!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "s3"),
                    ("VEIL_S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com"),
                ]),
                tmp.path().join("cfg"),
            ),
            Err(DesktopError::Config(_))
        ));

        // S3 cleartext HTTP rejected without explicit opt-in
        assert!(matches!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "s3"),
                    ("VEIL_S3_ENDPOINT", "http://127.0.0.1:9000"),
                    ("VEIL_S3_BUCKET", "veil-bucket"),
                    ("VEIL_S3_REGION", "us-east-1"),
                    ("VEIL_S3_ACCESS_KEY_ID", "AKIA"),
                    ("VEIL_S3_SECRET_ACCESS_KEY", "SECRET"),
                ]),
                tmp.path().join("cfg"),
            ),
            Err(DesktopError::Config(_))
        ));

        // OneDrive invalid bearer token (CRLF injection) never leaked in error
        let bad_od_tok = "BAD_SECRET_TOKEN\r\nX-Injected: 1";
        let od_err = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "onedrive"),
                ("VEIL_ONEDRIVE_BEARER_TOKEN", bad_od_tok),
            ]),
            tmp.path().join("cfg"),
        )
        .unwrap_err();
        assert!(matches!(od_err, DesktopError::Config(_)));
        assert!(!od_err.to_string().contains("BAD_SECRET_TOKEN"));

        // Google Drive missing shared drive ID & invalid token redaction
        let invalid_gdrive_token = "BAD_GD_SECRET token-with-space";
        let gd_err = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "gdrive"),
                ("VEIL_GDRIVE_BEARER_TOKEN", invalid_gdrive_token),
            ]),
            tmp.path().join("cfg"),
        )
        .unwrap_err();
        assert!(matches!(gd_err, DesktopError::Config(_)));
        assert!(!gd_err.to_string().contains("BAD_GD_SECRET"));

        assert!(matches!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "gdrive"),
                    ("VEIL_GDRIVE_BEARER_TOKEN", "valid_token"),
                    ("VEIL_GDRIVE_ROOT_MODE", "shared_drive"),
                ]),
                tmp.path().join("cfg"),
            ),
            Err(DesktopError::Config(_))
        ));

        // Google Drive cleartext HTTP rejected without explicit opt-in
        assert!(matches!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "gdrive"),
                    ("VEIL_GDRIVE_BEARER_TOKEN", "valid_token"),
                    ("VEIL_GDRIVE_API_BASE_URL", "http://127.0.0.1:9999"),
                ]),
                tmp.path().join("cfg"),
            ),
            Err(DesktopError::Config(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn storage_backend_config_rejects_crlf_malformed_urls_userinfo_conflicts_and_redacts_errors() {
        let tmp = tempdir().unwrap();

        // 1. CRLF / control-char injection rejected in S3 credentials, bucket/region/prefix, and all cloud URLs.
        let s3_crlf_cases: &[(&str, &str)] = &[
            ("VEIL_S3_ACCESS_KEY_ID", "AKIA_CANARY_111\r\nX-Injected: 1"),
            (
                "VEIL_S3_SECRET_ACCESS_KEY",
                "SECRET_CANARY_222\r\nX-Injected: 1",
            ),
            (
                "VEIL_S3_SESSION_TOKEN",
                "SESSION_CANARY_333\r\nX-Injected: 1",
            ),
            (
                "VEIL_S3_ENDPOINT",
                "https://s3.example.com/\r\nX-Injected: 1",
            ),
            ("VEIL_S3_BUCKET", "veil-bucket\nnewline"),
            ("VEIL_S3_REGION", "us-east-1\0null"),
            ("VEIL_S3_KEY_PREFIX", "tenant\ttab"),
        ];
        for &(field, bad_val) in s3_crlf_cases {
            let mut vars = vec![
                ("VEIL_STORAGE_BACKEND", "s3"),
                ("VEIL_S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com"),
                ("VEIL_S3_BUCKET", "veil-bucket"),
                ("VEIL_S3_REGION", "us-east-1"),
                ("VEIL_S3_ACCESS_KEY_ID", "AKIA_VALID"),
                ("VEIL_S3_SECRET_ACCESS_KEY", "SECRET_VALID"),
            ];
            if let Some(entry) = vars.iter_mut().find(|(k, _)| *k == field) {
                entry.1 = bad_val;
            } else {
                vars.push((field, bad_val));
            }
            let err =
                DesktopRuntimeConfig::from_env_lookup(env_lookup(&vars), tmp.path().join("cfg"))
                    .unwrap_err();
            let err_msg = format!("{err} | {err:?}");
            assert!(
                matches!(err, DesktopError::Config(_)),
                "expected Config error for {field}"
            );
            assert!(
                !err_msg.contains("CANARY_") && !err_msg.contains("X-Injected"),
                "error for {field} leaked raw secret/payload: {err_msg}"
            );
        }

        // 2. Malformed S3 endpoint URL with embedded secret canary must NEVER echo raw URL in Display or Debug.
        let canary_url = "not-a-url://URL_EMBEDDED_PASS_CANARY_555:bad";
        let s3_url_err = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "s3"),
                ("VEIL_S3_ENDPOINT", canary_url),
                ("VEIL_S3_BUCKET", "veil-bucket"),
                ("VEIL_S3_REGION", "us-east-1"),
                ("VEIL_S3_ACCESS_KEY_ID", "AKIA_VALID"),
                ("VEIL_S3_SECRET_ACCESS_KEY", "SECRET_VALID"),
            ]),
            tmp.path().join("cfg"),
        )
        .unwrap_err();
        let s3_url_msg = format!("{s3_url_err} | {s3_url_err:?}");
        assert!(
            !s3_url_msg.contains("URL_EMBEDDED_PASS_CANARY_555"),
            "malformed S3 endpoint error leaked raw URL: {s3_url_msg}"
        );

        // 3. Cloud endpoint URLs reject CRLF, empty host (`https://`), embedded userinfo, query, fragment.
        for bad_url in [
            "https://graph.microsoft.com/v1.0\r\nX-Injected: evil",
            "https://",
            "https://user:URL_USERINFO_CANARY@graph.microsoft.com/v1.0",
            "https://graph.microsoft.com/v1.0?foo=bar",
            "https://graph.microsoft.com/v1.0#frag",
        ] {
            let err = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "onedrive"),
                    ("VEIL_ONEDRIVE_BEARER_TOKEN", "valid_od_token"),
                    ("VEIL_ONEDRIVE_GRAPH_BASE_URL", bad_url),
                ]),
                tmp.path().join("cfg"),
            )
            .unwrap_err();
            assert!(!err.to_string().contains("URL_USERINFO_CANARY"));
        }

        for url_var in ["VEIL_GDRIVE_API_BASE_URL", "VEIL_GDRIVE_UPLOAD_BASE_URL"] {
            for bad_url in [
                "https://www.googleapis.com/drive/v3\r\nX-Injected: evil",
                "https://",
                "https://user:GDRIVE_CANARY@evil.com/drive/v3",
                "https://www.googleapis.com/drive/v3?key=secret",
                "https://www.googleapis.com/drive/v3#frag",
            ] {
                let err = DesktopRuntimeConfig::from_env_lookup(
                    env_lookup(&[
                        ("VEIL_STORAGE_BACKEND", "gdrive"),
                        ("VEIL_GDRIVE_BEARER_TOKEN", "valid_gd_token"),
                        (url_var, bad_url),
                    ]),
                    tmp.path().join("cfg"),
                )
                .unwrap_err();
                assert!(
                    matches!(err, DesktopError::Config(_)),
                    "expected {url_var}={bad_url:?} to fail closed"
                );
                assert!(!err.to_string().contains("GDRIVE_CANARY"));
            }
        }
    }

    #[test]
    fn storage_backend_config_rejects_conflicting_root_and_drive_target_env_vars() {
        let tmp = tempdir().unwrap();

        // Conflicting Google Drive root mode env combinations must fail closed.
        let gdrive_conflicts: &[&[(&str, &str)]] = &[
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "app_data_folder"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0ABcDef"),
            ],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "app_data_folder"),
                ("VEIL_GDRIVE_FOLDER_NAME", "Veil"),
            ],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "app_data_folder"),
                ("VEIL_GDRIVE_FOLDER_ID", "1FolderId"),
            ],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "drive_folder"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0ABcDef"),
            ],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "drive_folder"),
                ("VEIL_GDRIVE_FOLDER_ID", "1FolderId"),
            ],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "shared_drive"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0ABcDef"),
                ("VEIL_GDRIVE_FOLDER_NAME", "Veil"),
            ],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "shared_drive"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0ABcDef"),
                ("VEIL_GDRIVE_FOLDER_ID", "1FolderId"),
            ],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "shared_drive_folder"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0ABcDef"),
                ("VEIL_GDRIVE_FOLDER_ID", "1FolderId"),
                ("VEIL_GDRIVE_FOLDER_NAME", "Veil"),
            ],
        ];
        for conflict in gdrive_conflicts {
            let mut vars = vec![
                ("VEIL_STORAGE_BACKEND", "gdrive"),
                ("VEIL_GDRIVE_BEARER_TOKEN", "valid_gd_token"),
            ];
            vars.extend_from_slice(conflict);
            assert!(
                DesktopRuntimeConfig::from_env_lookup(env_lookup(&vars), tmp.path().join("cfg"))
                    .is_err(),
                "expected conflicting gdrive env vars {conflict:?} to fail closed"
            );
        }

        // 5. Conflicting OneDrive target env combinations must fail closed.
        let onedrive_conflicts: &[&[(&str, &str)]] = &[
            &[
                ("VEIL_ONEDRIVE_DRIVE_TARGET", "me"),
                ("VEIL_ONEDRIVE_DRIVE_ID", "drv1"),
            ],
            &[
                ("VEIL_ONEDRIVE_DRIVE_TARGET", "me"),
                ("VEIL_ONEDRIVE_SITE_ID", "site1"),
            ],
            &[
                ("VEIL_ONEDRIVE_DRIVE_TARGET", "app_root"),
                ("VEIL_ONEDRIVE_DRIVE_ID", "drv1"),
            ],
            &[
                ("VEIL_ONEDRIVE_DRIVE_TARGET", "app_root"),
                ("VEIL_ONEDRIVE_SITE_ID", "site1"),
            ],
            &[
                ("VEIL_ONEDRIVE_DRIVE_TARGET", "drive_id"),
                ("VEIL_ONEDRIVE_DRIVE_ID", "drv1"),
                ("VEIL_ONEDRIVE_SITE_ID", "site1"),
            ],
            &[
                ("VEIL_ONEDRIVE_DRIVE_TARGET", "site_drive"),
                ("VEIL_ONEDRIVE_SITE_ID", "site1"),
                ("VEIL_ONEDRIVE_DRIVE_ID", "drv1"),
            ],
        ];
        for conflict in onedrive_conflicts {
            let mut vars = vec![
                ("VEIL_STORAGE_BACKEND", "onedrive"),
                ("VEIL_ONEDRIVE_BEARER_TOKEN", "valid_od_token"),
            ];
            vars.extend_from_slice(conflict);
            assert!(
                DesktopRuntimeConfig::from_env_lookup(env_lookup(&vars), tmp.path().join("cfg"))
                    .is_err(),
                "expected conflicting onedrive env vars {conflict:?} to fail closed"
            );
        }
    }

    #[test]
    fn desktop_app_state_storage_backend_lazily_initializes_before_first_mount() {
        let tmp = tempdir().unwrap();
        let sync_dir = tmp.path().join("nc-sync");
        fs::create_dir_all(&sync_dir).unwrap();
        let sync_dir_str = sync_dir.to_string_lossy().into_owned();

        let configs = [
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "nextcloud"),
                    ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                    ("VEIL_NEXTCLOUD_USER", "alice"),
                    ("VEIL_NEXTCLOUD_APP_PASSWORD", "app-pass-12345"),
                ]),
                tmp.path().join("cfg-nc-webdav"),
            )
            .unwrap(),
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "nextcloud-local"),
                    ("VEIL_SYNC_ROOT", &sync_dir_str),
                ]),
                tmp.path().join("cfg-nc-local"),
            )
            .unwrap(),
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "s3"),
                    ("VEIL_S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com"),
                    ("VEIL_S3_BUCKET", "veil-bucket"),
                    ("VEIL_S3_REGION", "us-east-1"),
                    ("VEIL_S3_ACCESS_KEY_ID", "AKIA_VALID"),
                    ("VEIL_S3_SECRET_ACCESS_KEY", "SECRET_VALID"),
                ]),
                tmp.path().join("cfg-s3"),
            )
            .unwrap(),
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "onedrive"),
                    ("VEIL_ONEDRIVE_BEARER_TOKEN", "valid_od_token"),
                ]),
                tmp.path().join("cfg-od"),
            )
            .unwrap(),
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "gdrive"),
                    ("VEIL_GDRIVE_BEARER_TOKEN", "valid_gd_token"),
                ]),
                tmp.path().join("cfg-gd"),
            )
            .unwrap(),
        ];

        for cfg in configs {
            let kind = cfg.storage_backend.kind();
            let state = DesktopAppState::new(cfg).unwrap();
            assert!(
                state.storage_backend().is_some(),
                "storage_backend() must lazily initialize before first mount for `{kind}`"
            );
            assert!(
                state.app_status().storage_configured,
                "storage_configured must be true for `{kind}`"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn nextcloud_webdav_config_enforces_https_loopback_xor_credentials_redaction_and_no_disk_scan()
    {
        let tmp = tempdir().unwrap();

        // 1. Explicit `VEIL_STORAGE_BACKEND=nextcloud` fails closed when URL, user, or creds are missing.
        for incomplete in [
            &[("VEIL_STORAGE_BACKEND", "nextcloud")][..],
            &[
                ("VEIL_STORAGE_BACKEND", "nextcloud"),
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
            ][..],
            &[
                ("VEIL_STORAGE_BACKEND", "nextcloud"),
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                ("VEIL_NEXTCLOUD_USER", "alice"),
            ][..],
            // Unset VEIL_STORAGE_BACKEND with any WebDAV env var must also fail closed.
            &[("VEIL_NEXTCLOUD_USER", "alice")][..],
            &[("VEIL_NEXTCLOUD_APP_PASSWORD", "orphan-pass")][..],
            &[("VEIL_NEXTCLOUD_ROOT_PATH", "CustomVeil")][..],
            &[("VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", "true")][..],
        ] {
            let res = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(incomplete),
                tmp.path().join("cfg-nc-incomplete"),
            );
            assert!(
                matches!(res, Err(DesktopError::Config(_))),
                "expected incomplete WebDAV env {incomplete:?} to fail closed"
            );
        }

        // 2. Both app password and bearer token set simultaneously must fail closed without leaking either.
        let both_err = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "nextcloud"),
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                ("VEIL_NEXTCLOUD_USER", "alice"),
                ("VEIL_NEXTCLOUD_APP_PASSWORD", "BOTH_PASS_CANARY_1"),
                ("VEIL_NEXTCLOUD_BEARER_TOKEN", "BOTH_BEARER_CANARY_2"),
            ]),
            tmp.path().join("cfg-nc-both"),
        )
        .unwrap_err()
        .to_string();
        assert!(!both_err.contains("BOTH_PASS_CANARY_1"));
        assert!(!both_err.contains("BOTH_BEARER_CANARY_2"));

        // 3. HTTPS-only by default: even loopback http:// is rejected without VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=true.
        assert!(matches!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "nextcloud"),
                    ("VEIL_NEXTCLOUD_URL", "http://127.0.0.1:8088"),
                    ("VEIL_NEXTCLOUD_USER", "alice"),
                    ("VEIL_NEXTCLOUD_APP_PASSWORD", "secret-pass"),
                ]),
                tmp.path().join("cfg-nc-http-denied"),
            ),
            Err(DesktopError::Config(_))
        ));

        // 4. Loopback http:// succeeds ONLY with explicit VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=true.
        for loopback_url in [
            "http://127.0.0.1:8088",
            "http://localhost:8088",
            "http://[::1]:8088",
        ] {
            let ok = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "nextcloud"),
                    ("VEIL_NEXTCLOUD_URL", loopback_url),
                    ("VEIL_NEXTCLOUD_USER", "alice"),
                    ("VEIL_NEXTCLOUD_APP_PASSWORD", "secret-pass"),
                    ("VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", "true"),
                ]),
                tmp.path().join("cfg-nc-loopback-ok"),
            );
            assert!(
                ok.is_ok(),
                "expected loopback {loopback_url} with opt-in to succeed: {ok:?}"
            );
        }

        // 5. Non-loopback http:// MUST fail closed even if VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=true.
        let non_loopback_cfg = DesktopRuntimeConfig {
            server_url: "https://veil.example.com".to_owned(),
            nextcloud_url: "https://cloud.example.com".to_owned(),
            config_dir: tmp.path().join("cfg-nc-remote-http"),
            sync_root: None,
            storage_backend: StorageBackendConfig::Nextcloud(Some(Box::new(
                NextcloudWebDavConfig::with_app_password(
                    "http://cloud.example.com",
                    "alice",
                    "secret-pass",
                )
                .with_allow_insecure_http(true),
            ))),
            sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
            keystore_memory_lock_policy: MemoryLockPolicy::Required,
            pinned_capability_key_fingerprint: None,
            kdf_params: KdfParams::owasp_recommended(),
            require_blob_commitments: false,
        };
        assert!(matches!(
            DesktopAppState::new(non_loopback_cfg),
            Err(DesktopError::Config(_))
        ));

        // 6. Control chars, whitespace-only secrets, invalid bearer tokens, and traversal root paths fail closed & redact.
        let bad_cases: &[(&str, &str)] = &[
            ("VEIL_NEXTCLOUD_USER", "alice\r\nX-Inject: 1"),
            (
                "VEIL_NEXTCLOUD_APP_PASSWORD",
                "NC_PASS_CANARY\r\nX-Inject: 1",
            ),
            ("VEIL_NEXTCLOUD_APP_PASSWORD", "    "),
            ("VEIL_NEXTCLOUD_ROOT_PATH", "../etc/passwd"),
            ("VEIL_NEXTCLOUD_ROOT_PATH", "Veil\r\nBad"),
        ];
        for &(field, bad_val) in bad_cases {
            let mut vars = vec![
                ("VEIL_STORAGE_BACKEND", "nextcloud"),
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                ("VEIL_NEXTCLOUD_USER", "alice"),
                ("VEIL_NEXTCLOUD_APP_PASSWORD", "valid-pass"),
            ];
            if let Some(entry) = vars.iter_mut().find(|(k, _)| *k == field) {
                entry.1 = bad_val;
            } else {
                vars.push((field, bad_val));
            }
            let err = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&vars),
                tmp.path().join("cfg-nc-bad-field"),
            )
            .unwrap_err();
            let rendered = format!("{err} | {err:?}");
            assert!(matches!(err, DesktopError::Config(_)));
            assert!(
                !rendered.contains("NC_PASS_CANARY") && !rendered.contains("X-Inject"),
                "error for {field} leaked secret payload: {rendered}"
            );
        }

        let bad_bearer_err = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "nextcloud"),
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                ("VEIL_NEXTCLOUD_USER", "alice"),
                ("VEIL_NEXTCLOUD_BEARER_TOKEN", "NC_BEARER_CANARY has space"),
            ]),
            tmp.path().join("cfg-nc-bad-bearer"),
        )
        .unwrap_err()
        .to_string();
        assert!(!bad_bearer_err.contains("NC_BEARER_CANARY"));

        // 7. Custom CA PEM path validation for Nextcloud WebDAV.
        let bad_pem = tmp.path().join("nc-bad.pem");
        fs::write(&bad_pem, b"NOT A PEM").unwrap();
        let good_pem = tmp.path().join("nc-good.pem");
        fs::write(
            &good_pem,
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let bad_pem_str = bad_pem.to_string_lossy().into_owned();
        assert!(matches!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "nextcloud"),
                    ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                    ("VEIL_NEXTCLOUD_USER", "alice"),
                    ("VEIL_NEXTCLOUD_APP_PASSWORD", "valid-pass"),
                    ("VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH", &bad_pem_str),
                ]),
                tmp.path().join("cfg-nc-bad-pem"),
            ),
            Err(DesktopError::Config(_))
        ));
        let good_pem_str = good_pem.to_string_lossy().into_owned();
        assert!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[
                    ("VEIL_STORAGE_BACKEND", "nextcloud"),
                    ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                    ("VEIL_NEXTCLOUD_USER", "alice"),
                    ("VEIL_NEXTCLOUD_APP_PASSWORD", "valid-pass"),
                    ("VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH", &good_pem_str),
                ]),
                tmp.path().join("cfg-nc-good-pem"),
            )
            .is_ok()
        );

        // 8. In direct Nextcloud WebDAV mode, `discover_local_workspaces()` MUST NOT scan `<sync_root>/Veil/`.
        let fake_sync = tmp.path().join("ignored-sync-dir");
        let sync_ws = veil_crypto::WorkspaceId::random().as_str().to_owned();
        fs::create_dir_all(fake_sync.join(NEXTCLOUD_VEIL_ROOT_DIR).join(&sync_ws)).unwrap();
        let fake_sync_str = fake_sync.to_string_lossy().into_owned();
        let webdav_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_STORAGE_BACKEND", "nextcloud"),
                ("VEIL_NEXTCLOUD_URL", "https://cloud.example.com"),
                ("VEIL_NEXTCLOUD_USER", "alice"),
                ("VEIL_NEXTCLOUD_APP_PASSWORD", "valid-pass"),
                ("VEIL_SYNC_ROOT", &fake_sync_str),
            ]),
            tmp.path().join("cfg-nc-nodisk"),
        )
        .unwrap();
        let webdav_state = DesktopAppState::new(webdav_cfg).unwrap();
        assert!(webdav_state.sync_root().is_none());
        assert!(!webdav_state.app_status().sync_root_configured);
        assert!(webdav_state.app_status().storage_configured);
        assert!(
            webdav_state.discover_local_workspaces().is_empty(),
            "direct WebDAV mode must not scan local sync_root directories"
        );

        // 9. M8: VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=false does NOT falsely activate WebDAV mode,
        //    while malformed boolean strings fail closed.
        let allow_false_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[("VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", "false")]),
            tmp.path().join("cfg-nc-allow-false"),
        )
        .unwrap();
        assert!(matches!(
            allow_false_cfg.storage_backend,
            StorageBackendConfig::Nextcloud(None)
        ));
        assert!(matches!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[("VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", "maybe")]),
                tmp.path().join("cfg-nc-allow-bad"),
            ),
            Err(DesktopError::Config(_))
        ));

        // 10. Loopback-lookalike URLs are rejected even with VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=true.
        for lookalike in [
            "http://localhost.evil.com",
            "http://0.0.0.0:8088",
            "http://[::]:8088",
            "http://[::ffff:127.0.0.1]:8088",
        ] {
            assert!(
                matches!(
                    DesktopRuntimeConfig::from_env_lookup(
                        env_lookup(&[
                            ("VEIL_STORAGE_BACKEND", "nextcloud"),
                            ("VEIL_NEXTCLOUD_URL", lookalike),
                            ("VEIL_NEXTCLOUD_USER", "alice"),
                            ("VEIL_NEXTCLOUD_APP_PASSWORD", "valid-pass"),
                            ("VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", "true"),
                        ]),
                        tmp.path().join("cfg-nc-lookalike"),
                    ),
                    Err(DesktopError::Config(_))
                ),
                "expected loopback-lookalike URL `{lookalike}` to be rejected"
            );
        }

        // 11. app_status().nextcloud_url derives from active StorageBackendConfig::Nextcloud(Some(cfg)).
        let mut derived_cfg = DesktopRuntimeConfig::from_env_lookup(
            env_lookup(&[
                ("VEIL_SERVER_URL", "https://api.example.com"),
                (
                    "VEIL_NEXTCLOUD_URL",
                    "https://stale-placeholder.example.com",
                ),
            ]),
            tmp.path().join("cfg-nc-derived-url"),
        )
        .unwrap();
        derived_cfg.storage_backend = StorageBackendConfig::Nextcloud(Some(Box::new(
            NextcloudWebDavConfig::with_app_password(
                "https://active-cloud.example.com/nc",
                "alice",
                "valid-pass",
            ),
        )));
        let derived_state = DesktopAppState::new(derived_cfg).unwrap();
        assert_eq!(
            derived_state.app_status().nextcloud_url,
            "https://active-cloud.example.com/nc"
        );
    }

    #[test]
    fn service_urls_reject_crlf_credentials_query_fragment_insecure_http_and_bad_schemes() {
        let tmp = tempdir().unwrap();

        let bad_nextcloud_urls = [
            "https://alice:NC_SECRET_CANARY@nextcloud.example.com",
            "https://nextcloud.example.com/\r\nX-Inject: 1",
            "https://nextcloud.example.com?token=NC_SECRET_CANARY",
            "https://nextcloud.example.com#frag",
            "http://nextcloud.example.com",
            "javascript:alert(1)",
            "not a url at all",
            "https://nextcloud.example.com\r\n",
        ];
        for bad in bad_nextcloud_urls {
            let err = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[("VEIL_NEXTCLOUD_URL", bad)]),
                tmp.path().join("cfg-nc-bad"),
            )
            .unwrap_err()
            .to_string();
            assert!(
                !err.contains("NC_SECRET_CANARY") && !err.contains("javascript"),
                "VEIL_NEXTCLOUD_URL error must never echo raw secrets or schemes: {err}"
            );

            // Direct `DesktopAppState::new` must also reject invalid `nextcloud_url`.
            let direct_cfg = DesktopRuntimeConfig {
                server_url: "http://127.0.0.1:8080".to_owned(),
                nextcloud_url: bad.to_owned(),
                config_dir: tmp.path().join("cfg-nc-direct"),
                sync_root: None,
                storage_backend: StorageBackendConfig::Nextcloud(None),
                sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
                keystore_memory_lock_policy: MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::owasp_recommended(),
                require_blob_commitments: false,
            };
            let direct_err = DesktopAppState::new(direct_cfg).unwrap_err().to_string();
            assert!(
                !direct_err.contains("NC_SECRET_CANARY") && !direct_err.contains("javascript"),
                "DesktopAppState::new error must never echo raw secrets or schemes: {direct_err}"
            );
        }

        // `VEIL_SERVER_URL` with embedded CRLF must be rejected in BOTH `from_env_lookup` and `DesktopAppState::new`.
        let crlf_server = "https://veil.example.com/\r\nX-Inject: 1";
        assert!(
            DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[("VEIL_SERVER_URL", crlf_server)]),
                tmp.path().join("cfg-srv-bad"),
            )
            .is_err()
        );
        let direct_srv_cfg = DesktopRuntimeConfig {
            server_url: crlf_server.to_owned(),
            nextcloud_url: "http://127.0.0.1:8088".to_owned(),
            config_dir: tmp.path().join("cfg-srv-direct"),
            sync_root: None,
            storage_backend: StorageBackendConfig::Nextcloud(None),
            sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
            keystore_memory_lock_policy: MemoryLockPolicy::Required,
            pinned_capability_key_fingerprint: None,
            kdf_params: KdfParams::owasp_recommended(),
            require_blob_commitments: false,
        };
        assert!(DesktopAppState::new(direct_srv_cfg).is_err());

        // Valid https:// and loopback http:// service URLs continue to succeed.
        for valid in [
            "https://nextcloud.example.com",
            "http://127.0.0.1:8088",
            "http://localhost:8088",
            "http://[::1]:8088",
        ] {
            let cfg = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(&[("VEIL_SERVER_URL", valid), ("VEIL_NEXTCLOUD_URL", valid)]),
                tmp.path().join("cfg-ok"),
            )
            .expect("valid https or loopback http service URL must succeed");
            assert!(DesktopAppState::new(cfg).is_ok());
        }
    }

    #[test]
    fn onedrive_gdrive_and_runtime_env_vars_reject_trailing_crlf_and_redact_scheme_canary() {
        let tmp = tempdir().unwrap();

        let onedrive_crlf_cases = [
            ("VEIL_ONEDRIVE_DRIVE_ID", "drv123\r\n"),
            ("VEIL_ONEDRIVE_SITE_ID", "site123\r\n"),
            ("VEIL_ONEDRIVE_ROOT_PATH", "/Veil\r\n"),
            ("VEIL_ONEDRIVE_LOCAL_SYNC_ROOT", "/tmp/sync\r\n"),
            ("VEIL_ONEDRIVE_DRIVE_TARGET", "me\r\n"),
        ];
        for (key, val) in onedrive_crlf_cases {
            let vars = [
                ("VEIL_STORAGE_BACKEND", "onedrive"),
                ("VEIL_ONEDRIVE_BEARER_TOKEN", "valid_od_token"),
                (key, val),
            ];
            assert!(
                DesktopRuntimeConfig::from_env_lookup(env_lookup(&vars), tmp.path().join("cfg-od"))
                    .is_err(),
                "expected trailing CRLF in `{key}` to be rejected fail-closed"
            );
        }

        let gdrive_crlf_cases: &[&[(&str, &str)]] = &[
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "shared_drive"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0AM_Drive\r\n"),
            ],
            &[("VEIL_GDRIVE_FOLDER_NAME", "Veil\r\n")],
            &[
                ("VEIL_GDRIVE_ROOT_MODE", "shared_drive_folder"),
                ("VEIL_GDRIVE_SHARED_DRIVE_ID", "0AM_Drive"),
                ("VEIL_GDRIVE_ROOT_FOLDER_ID", "1Folder\r\n"),
            ],
            &[("VEIL_GDRIVE_ROOT_MODE", "drive_folder\r\n")],
        ];
        for extra in gdrive_crlf_cases {
            let mut vars = vec![
                ("VEIL_STORAGE_BACKEND", "gdrive"),
                ("VEIL_GDRIVE_BEARER_TOKEN", "valid_gd_token"),
            ];
            vars.extend_from_slice(extra);
            assert!(
                DesktopRuntimeConfig::from_env_lookup(env_lookup(&vars), tmp.path().join("cfg-gd"))
                    .is_err(),
                "expected trailing CRLF in {extra:?} to be rejected fail-closed"
            );
        }

        // `validate_cloud_endpoint_url` must never echo arbitrary scheme canaries in errors.
        let canary_url = "secretschemecanary://example.com";
        let scheme_cases: &[(&str, &[(&str, &str)])] = &[
            (
                "s3",
                &[
                    ("VEIL_STORAGE_BACKEND", "s3"),
                    ("VEIL_S3_ENDPOINT", canary_url),
                    ("VEIL_S3_BUCKET", "veil-bucket"),
                    ("VEIL_S3_REGION", "us-east-1"),
                    ("VEIL_S3_ACCESS_KEY_ID", "AKIA_VALID"),
                    ("VEIL_S3_SECRET_ACCESS_KEY", "SECRET_VALID"),
                ],
            ),
            (
                "onedrive",
                &[
                    ("VEIL_STORAGE_BACKEND", "onedrive"),
                    ("VEIL_ONEDRIVE_BEARER_TOKEN", "valid_od_token"),
                    ("VEIL_ONEDRIVE_GRAPH_BASE_URL", canary_url),
                ],
            ),
            (
                "gdrive_api",
                &[
                    ("VEIL_STORAGE_BACKEND", "gdrive"),
                    ("VEIL_GDRIVE_BEARER_TOKEN", "valid_gd_token"),
                    ("VEIL_GDRIVE_API_BASE_URL", canary_url),
                ],
            ),
            (
                "gdrive_upload",
                &[
                    ("VEIL_STORAGE_BACKEND", "gdrive"),
                    ("VEIL_GDRIVE_BEARER_TOKEN", "valid_gd_token"),
                    ("VEIL_GDRIVE_UPLOAD_BASE_URL", canary_url),
                ],
            ),
        ];
        for (name, vars) in scheme_cases {
            let err = DesktopRuntimeConfig::from_env_lookup(
                env_lookup(vars),
                tmp.path().join(format!("cfg-{name}")),
            )
            .unwrap_err()
            .to_string();
            assert!(
                !err.contains("secretschemecanary"),
                "validate_cloud_endpoint_url error for `{name}` must not echo scheme canary: {err}"
            );
            assert!(
                err.contains("unsupported scheme"),
                "expected unsupported scheme error for `{name}`, got: {err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn runtime_config_from_env_os_lookup_rejects_non_utf8_env_vars_fail_closed() {
        use std::os::unix::ffi::OsStringExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let bad_val = |prefix: &[u8]| {
            let mut bytes = prefix.to_vec();
            bytes.push(0xFF);
            OsString::from_vec(bytes)
        };

        // Top-level security/routing/sandbox env vars must fail closed on non-UTF-8 bytes.
        let top_level_cases: &[(&str, &[u8])] = &[
            ("VEIL_SANDBOX_STRICT", b"true"),
            ("VEIL_SANDBOX_MODE", b"strict"),
            ("VEIL_STORAGE_BACKEND", b"s3"),
            ("VEIL_SERVER_CAPABILITY_KEY_FINGERPRINT", b"abcd"),
            ("VEIL_SERVER_URL", b"https://api.example.test"),
            ("VEIL_NEXTCLOUD_URL", b"https://nc.example.test"),
            ("VEIL_SYNC_ROOT", b"/tmp/veil"),
        ];
        for (key, prefix) in top_level_cases {
            let invalid = bad_val(prefix);
            let res = DesktopRuntimeConfig::from_env_os_lookup(
                |k| (k == *key).then(|| invalid.clone()),
                tmp.path().join("cfg-top"),
            );
            assert!(
                matches!(res, Err(DesktopError::Config(_))),
                "expected non-UTF-8 `{key}` to fail closed with Config error, got: {res:?}"
            );
        }

        // Backend secrets and parameters must also fail closed on non-UTF-8 bytes.
        let s3_bad_secret = bad_val(b"secret");
        let s3_res = DesktopRuntimeConfig::from_env_os_lookup(
            |k| match k {
                "VEIL_STORAGE_BACKEND" => Some(OsString::from("s3")),
                "VEIL_S3_ENDPOINT" => Some(OsString::from("https://s3.example.test")),
                "VEIL_S3_BUCKET" => Some(OsString::from("veil-bucket")),
                "VEIL_S3_REGION" => Some(OsString::from("us-east-1")),
                "VEIL_S3_ACCESS_KEY_ID" => Some(OsString::from("AKIA_VALID")),
                "VEIL_S3_SECRET_ACCESS_KEY" => Some(s3_bad_secret.clone()),
                _ => None,
            },
            tmp.path().join("cfg-s3-nonutf8"),
        );
        assert!(matches!(s3_res, Err(DesktopError::Config(_))));

        let od_bad_token = bad_val(b"token");
        let od_res = DesktopRuntimeConfig::from_env_os_lookup(
            |k| match k {
                "VEIL_STORAGE_BACKEND" => Some(OsString::from("onedrive")),
                "VEIL_ONEDRIVE_BEARER_TOKEN" => Some(od_bad_token.clone()),
                _ => None,
            },
            tmp.path().join("cfg-od-nonutf8"),
        );
        assert!(matches!(od_res, Err(DesktopError::Config(_))));

        let gd_bad_token = bad_val(b"token");
        let gd_res = DesktopRuntimeConfig::from_env_os_lookup(
            |k| match k {
                "VEIL_STORAGE_BACKEND" => Some(OsString::from("gdrive")),
                "VEIL_GDRIVE_BEARER_TOKEN" => Some(gd_bad_token.clone()),
                _ => None,
            },
            tmp.path().join("cfg-gd-nonutf8"),
        );
        assert!(matches!(gd_res, Err(DesktopError::Config(_))));

        for nc_key in [
            "VEIL_NEXTCLOUD_USER",
            "VEIL_NEXTCLOUD_APP_PASSWORD",
            "VEIL_NEXTCLOUD_BEARER_TOKEN",
            "VEIL_NEXTCLOUD_ROOT_PATH",
        ] {
            let bad_nc = bad_val(b"ncval");
            let nc_res = DesktopRuntimeConfig::from_env_os_lookup(
                |k| match k {
                    "VEIL_STORAGE_BACKEND" => Some(OsString::from("nextcloud")),
                    "VEIL_NEXTCLOUD_URL" => Some(OsString::from("https://cloud.example.com")),
                    key if key == nc_key => Some(bad_nc.clone()),
                    "VEIL_NEXTCLOUD_USER" => Some(OsString::from("alice")),
                    "VEIL_NEXTCLOUD_APP_PASSWORD" => Some(OsString::from("valid-pass")),
                    _ => None,
                },
                tmp.path().join("cfg-nc-nonutf8"),
            );
            assert!(
                matches!(nc_res, Err(DesktopError::Config(_))),
                "expected non-UTF-8 `{nc_key}` to fail closed"
            );
        }
    }

    #[test]
    fn s3_custom_ca_pem_path_rejects_non_pem_content_and_accepts_pem_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_pem = tmp.path().join("bad.pem");
        fs::write(&bad_pem, b"NOT A VALID PEM CERT").unwrap();
        let reversed_pem = tmp.path().join("reversed.pem");
        fs::write(
            &reversed_pem,
            b"-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n",
        )
        .unwrap();
        let good_pem = tmp.path().join("good.pem");
        fs::write(
            &good_pem,
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let make_vars = |path: &Path| -> Vec<(&'static str, String)> {
            vec![
                ("VEIL_STORAGE_BACKEND", "s3".to_owned()),
                ("VEIL_S3_ENDPOINT", "https://s3.example.test".to_owned()),
                ("VEIL_S3_BUCKET", "veil-bucket".to_owned()),
                ("VEIL_S3_REGION", "us-east-1".to_owned()),
                ("VEIL_S3_ACCESS_KEY_ID", "AKIA_VALID".to_owned()),
                ("VEIL_S3_SECRET_ACCESS_KEY", "SECRET_VALID".to_owned()),
                (
                    "VEIL_S3_CUSTOM_CA_PEM_PATH",
                    path.to_string_lossy().into_owned(),
                ),
            ]
        };

        for bad in [&bad_pem, &reversed_pem] {
            let vars = make_vars(bad);
            let res = DesktopRuntimeConfig::from_env_lookup(
                |k| vars.iter().find(|(vk, _)| *vk == k).map(|(_, v)| v.clone()),
                tmp.path().join("cfg-bad-pem"),
            );
            assert!(
                matches!(res, Err(DesktopError::Config(_))),
                "expected invalid PEM `{}` to fail closed",
                bad.display()
            );
        }

        let good_vars = make_vars(&good_pem);
        let ok = DesktopRuntimeConfig::from_env_lookup(
            |k| {
                good_vars
                    .iter()
                    .find(|(vk, _)| *vk == k)
                    .map(|(_, v)| v.clone())
            },
            tmp.path().join("cfg-good-pem"),
        );
        assert!(ok.is_ok(), "expected valid PEM markers to succeed: {ok:?}");
    }

    #[allow(clippy::too_many_lines)]
    fn build_seeded_desktop_state(
        base_time: DateTime<Utc>,
        access_ttl_secs: i64,
        claim_ttl_secs: i64,
    ) -> (
        tempfile::TempDir,
        DesktopAppState,
        Arc<std::sync::atomic::AtomicI64>,
        Uuid,
        Uuid,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let clock_unix = Arc::new(AtomicI64::new(base_time.timestamp()));
        let clock_ref = Arc::clone(&clock_unix);
        let clock: CliClock = Arc::new(move || {
            DateTime::<Utc>::from_timestamp(clock_ref.load(Ordering::SeqCst), 0).unwrap()
        });

        let cfg = DesktopRuntimeConfig {
            server_url: "http://127.0.0.1:18080".to_owned(),
            nextcloud_url: "http://127.0.0.1:18088".to_owned(),
            config_dir: tmp.path().join("cfg"),
            sync_root: Some(tmp.path().join("sync")),
            storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
            sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
            keystore_memory_lock_policy: MemoryLockPolicy::Required,
            pinned_capability_key_fingerprint: None,
            kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
            require_blob_commitments: false,
        };
        let state = DesktopAppState::with_clock(cfg, clock).unwrap();

        let session_id = Uuid::new_v4();
        let access_expires_at = base_time + chrono::Duration::seconds(access_ttl_secs);
        let refresh_expires_at = access_expires_at + chrono::Duration::seconds(3600);
        let local_session = LocalSession {
            version: 1,
            server_url: "http://127.0.0.1:18080".to_owned(),
            user_id: "usr_expiry_test".to_owned(),
            username: "expiry@veil.test".to_owned(),
            session_id,
            role: "user".to_owned(),
            access_token: SecretText::new("access-secret-token".to_owned()),
            refresh_token: SecretText::new("refresh-secret-token".to_owned()),
            access_expires_at,
            refresh_expires_at,
            totp_enrolled: true,
            step_up_token: Some(SecretText::new("step-up-secret".to_owned())),
            step_up_verified_at: Some(base_time),
            step_up_expires_at: Some(access_expires_at),
            active_device_id: Some("dev_expiry_test".to_owned()),
        };
        let session_handle = state.session_registry.register_secret(local_session);
        *lock_unpoisoned(&state.session) = SessionSlot::Authenticated {
            handle: session_handle,
            user_id: "usr_expiry_test".to_owned(),
            username: "expiry@veil.test".to_owned(),
            session_id,
            role: "user".to_owned(),
            totp_enrolled: true,
            totp_verified: true,
            access_expires_at,
            refresh_expires_at,
            refresh_epoch: 0,
            step_up_expires_at: Some(access_expires_at),
            active_device_id: Some("dev_expiry_test".to_owned()),
            unlocked_vault: None,
        };

        let doc_id = Uuid::new_v4();
        let claim_expires_at = base_time + chrono::Duration::seconds(claim_ttl_secs);
        let doc_registry = PurgeRegistry::new();
        let meta = DocumentMetadata::new(
            "secret.md".to_owned(),
            "/Docs/secret.md".to_owned(),
            "text/markdown".to_owned(),
            1,
            base_time,
            base_time,
        )
        .unwrap();
        let plaintext = ZeroizingPlaintext::with_policy(
            b"CONFIDENTIAL_PLAINTEXT_SENTINEL",
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
        let meta_handle = doc_registry.register_secret(meta);
        let pt_handle = doc_registry.register_secret(plaintext);
        let summary = OpenDocumentSessionDto {
            document_session_id: doc_id,
            workspace_id: "ws_expiry_test".to_owned(),
            resource_id: "res_expiry_test".to_owned(),
            opaque_blob_id: "blob_expiry_test".to_owned(),
            key_version: 1,
            cipher_suite: "aes-256-gcm".to_owned(),
            claim_id: Uuid::new_v4(),
            server_key_id: "kid_1".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            watermark_required: false,
            watermark_label: None,
            original_filename: "secret.md".to_owned(),
            virtual_path: "/Docs/secret.md".to_owned(),
            mime_hint: "text/markdown".to_owned(),
            document_version: 1,
            plaintext_bytes: 31,
            plaintext_sha256: "00".repeat(32),
            created_at: base_time,
            modified_at: base_time,
            opened_at: base_time,
            claim_expires_at,
            key_wrapping_mode: None,
            wk_version: None,
            edit_lease: None,
        };
        let active_doc = ActiveDocumentSession {
            summary,
            blob_version: VersionToken::new("v1").unwrap(),
            is_workspace_wrapped: false,
            wrapped_wk_version: None,
            last_persisted_draft_sha256: None,
            last_persisted_editor_revision: None,
            draft_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            save_commit_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            doc_registry,
            _metadata_handle: meta_handle,
            _plaintext_handle: pt_handle,
        };
        lock_unpoisoned(&state.active_documents)
            .docs
            .insert(doc_id, active_doc);

        let session_purge_hits = Arc::new(AtomicUsize::new(0));
        let sp_clone = Arc::clone(&session_purge_hits);
        let _ = state
            .session_purge_registry()
            .register_hook(move |_reason| {
                sp_clone.fetch_add(1, Ordering::SeqCst);
            });

        let doc_close_hits = Arc::new(AtomicUsize::new(0));
        let dc_clone = Arc::clone(&doc_close_hits);
        state.register_document_close_hook(move |closed_id| {
            if closed_id == doc_id {
                dc_clone.fetch_add(1, Ordering::SeqCst);
            }
            1
        });

        (
            tmp,
            state,
            clock_unix,
            session_id,
            doc_id,
            session_purge_hits,
            doc_close_hits,
        )
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn expired_access_token_enforces_and_purges_ram_across_all_session_accessors() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(1_760_000_000, 0).unwrap();

        // 1. `with_active_document_plaintext` purges expired session + active docs.
        {
            let (_tmp, state, clock, sid, doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            assert!(state.is_authenticated_session_active(sid));
            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            let err = state
                .with_active_document_plaintext(doc_id, Some(sid), |_, _, _| Ok(()))
                .unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 2. `document_session_summary` purges expired session + active docs.
        {
            let (_tmp, state, clock, _sid, doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            clock.store(base.timestamp() + 61, Ordering::SeqCst);
            let err = state.document_session_summary(doc_id).unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 3. `authenticated_session_identity` purges expired session + active docs.
        {
            let (_tmp, state, clock, sid, _doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            assert!(state.authenticated_session_identity(sid).is_ok());
            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            let err = state.authenticated_session_identity(sid).unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 4. `is_authenticated_session` / `is_authenticated_session_active` returns false and purges.
        {
            let (_tmp, state, clock, sid, _doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            assert!(!state.is_authenticated_session_active(sid));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 5. `clone_authenticated_session` purges expired session + active docs.
        {
            let (_tmp, state, clock, _sid, _doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            let op_reg = PurgeRegistry::new();
            let err = state.clone_authenticated_session(&op_reg).unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 6. `clone_authenticated_session_with_epochs` purges expired session + active docs.
        {
            let (_tmp, state, clock, _sid, _doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            let op_reg = PurgeRegistry::new();
            let err = state
                .clone_authenticated_session_with_epochs(&op_reg)
                .unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 7. `verify_save_session_continuity` purges expired session + active docs.
        {
            let (_tmp, state, clock, sid, doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            let err = state
                .verify_save_session_continuity(sid, doc_id, switch_epoch)
                .unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 8. `commit_saved_document_state` purges expired session + active docs.
        {
            let (_tmp, state, clock, sid, doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 120);
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            let commit = SavedDocumentCommit {
                opaque_blob_id: "blob_v2".to_owned(),
                blob_version: VersionToken::new("v2").unwrap(),
                key_version: 2,
                cipher_suite: "aes-256-gcm".to_owned(),
                is_workspace_wrapped: false,
                wrapped_wk_version: None,
                metadata: DocumentMetadata::new(
                    "secret.md".to_owned(),
                    "/Docs/secret.md".to_owned(),
                    "text/markdown".to_owned(),
                    2,
                    base,
                    base,
                )
                .unwrap(),
                plaintext: ZeroizingPlaintext::with_policy(
                    b"NEW_PLAINTEXT",
                    MemoryLockPolicy::BestEffort,
                )
                .unwrap(),
                plaintext_bytes: 13,
                plaintext_sha256: "11".repeat(32),
                claim_expires_at: base + chrono::Duration::seconds(300),
                claim_update: None,
            };
            let err = state
                .commit_saved_document_state(sid, doc_id, switch_epoch, commit)
                .unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn expired_claim_enforces_and_purges_document_from_ram_deterministically() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(1_760_000_000, 0).unwrap();

        // 1. `with_active_document_plaintext` removes & purges expired doc while keeping session active.
        {
            let (_tmp, state, clock, sid, doc_id, _sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 3600, 30);
            clock.store(base.timestamp() + 30, Ordering::SeqCst);
            let err = state
                .with_active_document_plaintext(doc_id, Some(sid), |_, _, _| Ok(()))
                .unwrap_err();
            assert!(matches!(err, DesktopError::CapabilityDenied(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
            assert!(state.is_authenticated_session_active(sid));
        }

        // 2. `document_session_summary` removes & purges expired doc.
        {
            let (_tmp, state, clock, sid, doc_id, _sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 3600, 30);
            clock.store(base.timestamp() + 30, Ordering::SeqCst);
            let err = state.document_session_summary(doc_id).unwrap_err();
            assert!(matches!(err, DesktopError::CapabilityDenied(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
            assert!(state.is_authenticated_session_active(sid));
        }

        // 3. `verify_save_session_continuity` removes & purges expired doc.
        {
            let (_tmp, state, clock, sid, doc_id, _sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 3600, 30);
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            clock.store(base.timestamp() + 30, Ordering::SeqCst);
            let err = state
                .verify_save_session_continuity(sid, doc_id, switch_epoch)
                .unwrap_err();
            assert!(matches!(err, DesktopError::CapabilityDenied(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 4. `commit_saved_document_state` removes & purges doc on expired existing claim OR expired commit claim.
        for (doc_claim_ttl, commit_claim_offset) in [(30, 300), (300, 30)] {
            let (_tmp, state, clock, sid, doc_id, _sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 3600, doc_claim_ttl);
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            clock.store(base.timestamp() + 45, Ordering::SeqCst);
            let commit = SavedDocumentCommit {
                opaque_blob_id: "blob_v2".to_owned(),
                blob_version: VersionToken::new("v2").unwrap(),
                key_version: 2,
                cipher_suite: "aes-256-gcm".to_owned(),
                is_workspace_wrapped: false,
                wrapped_wk_version: None,
                metadata: DocumentMetadata::new(
                    "secret.md".to_owned(),
                    "/Docs/secret.md".to_owned(),
                    "text/markdown".to_owned(),
                    2,
                    base,
                    base,
                )
                .unwrap(),
                plaintext: ZeroizingPlaintext::with_policy(
                    b"NEW_PLAINTEXT",
                    MemoryLockPolicy::BestEffort,
                )
                .unwrap(),
                plaintext_bytes: 13,
                plaintext_sha256: "22".repeat(32),
                claim_expires_at: base + chrono::Duration::seconds(commit_claim_offset),
                claim_update: None,
            };
            let err = state
                .commit_saved_document_state(sid, doc_id, switch_epoch, commit)
                .unwrap_err();
            assert!(matches!(err, DesktopError::CapabilityDenied(_)));
            assert_eq!(state.open_document_session_count(), 0);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }
    }

    fn make_saved_commit_for_continuity_test(base: DateTime<Utc>) -> SavedDocumentCommit {
        SavedDocumentCommit {
            opaque_blob_id: "blob_v2".to_owned(),
            blob_version: VersionToken::new("v2").unwrap(),
            key_version: 2,
            cipher_suite: "aes-256-gcm".to_owned(),
            is_workspace_wrapped: false,
            wrapped_wk_version: None,
            metadata: DocumentMetadata::new(
                "secret.md".to_owned(),
                "/Docs/secret.md".to_owned(),
                "text/markdown".to_owned(),
                2,
                base,
                base,
            )
            .unwrap(),
            plaintext: ZeroizingPlaintext::with_policy(
                b"NEW_PLAINTEXT",
                MemoryLockPolicy::BestEffort,
            )
            .unwrap(),
            plaintext_bytes: 13,
            plaintext_sha256: "33".repeat(32),
            claim_expires_at: base + chrono::Duration::seconds(300),
            claim_update: None,
        }
    }

    #[test]
    fn commit_saved_document_state_with_continuity_enforces_display_and_sandbox_guards() {
        use veil_sandbox::display_capture::{
            DisplayCaptureMode, DisplayCaptureStatus, MockDisplayCaptureProtector,
        };

        let base = DateTime::<Utc>::from_timestamp(1_760_000_000, 0).unwrap();
        let make_commit = || make_saved_commit_for_continuity_test(base);

        // 1. Advancing `display_protection_purge_epoch` rejects commit fail-closed.
        {
            let (_tmp, state, _clock, sid, doc_id, _sp_hits, _dc_hits) =
                build_seeded_desktop_state(base, 3600, 300);
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            let initial_purge_epoch =
                lock_unpoisoned(&state.active_documents).display_protection_purge_epoch;
            lock_unpoisoned(&state.active_documents).display_protection_purge_epoch =
                initial_purge_epoch.saturating_add(1);

            let err = state
                .commit_saved_document_state_with_continuity(
                    sid,
                    doc_id,
                    switch_epoch,
                    Some(initial_purge_epoch),
                    None,
                    make_commit(),
                )
                .unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
        }

        // 2. Advancing `initial_display_guard.failure_epoch()` rejects commit fail-closed.
        {
            let (_tmp, state, _clock, sid, doc_id, _sp_hits, _dc_hits) =
                build_seeded_desktop_state(base, 3600, 300);
            let protector = Arc::new(MockDisplayCaptureProtector::new_verified());
            let dp = Arc::new(
                crate::display_protection::DisplayProtectionManager::with_protector(
                    crate::display_protection::DisplayProtectionConfig {
                        mode: DisplayCaptureMode::MonitorOnly,
                        enforcement:
                            crate::display_protection::DisplayProtectionEnforcement::StrictFailClosed,
                        host_platform: "windows".to_owned(),
                    },
                    protector.clone(),
                )
                .unwrap(),
            );
            dp.protect_synthetic("main", "win32", "window_created", Ok(()))
                .unwrap();
            state.attach_display_protection(Arc::clone(&dp));
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            let initial_guard = state
                .current_display_protection_manager_and_epoch()
                .unwrap();

            // Simulate transient failure + re-protection so current access looks OK while failure_epoch advanced.
            protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
            let _ = dp.verify_synthetic_query("main", "win32", "transient_trip");
            protector.queue_query_result(Ok(DisplayCaptureStatus::Protected {
                mode: DisplayCaptureMode::MonitorOnly,
                verified_readback: true,
            }));
            let _ = dp.protect_synthetic("main", "win32", "reprotected", Ok(()));

            let err = state
                .commit_saved_document_state_with_continuity(
                    sid,
                    doc_id,
                    switch_epoch,
                    None,
                    initial_guard.as_ref(),
                    make_commit(),
                )
                .unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
        }
    }

    #[test]
    fn commit_saved_document_state_with_continuity_rejects_degraded_strict_sandbox() {
        use veil_sandbox::{
            HardwareAttestationReport, HardwareIsolationPosture, OsPipeSandboxExecutor,
            SandboxConfinementTier, SandboxExecutor, SandboxHostPosture, SandboxPlatform,
        };

        let base = DateTime::<Utc>::from_timestamp(1_760_000_000, 0).unwrap();
        let (_tmp, state, _clock, sid, doc_id, _sp_hits, _dc_hits) =
            build_seeded_desktop_state(base, 3600, 300);
        let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
        let fallback = OsPipeSandboxExecutor::new();
        let degraded_posture = SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "simulated degraded strict sandbox".to_owned(),
            },
            details: "simulated degraded strict sandbox".to_owned(),
        };
        let degraded_mgr = Arc::new(SandboxPostureManager::with_posture_and_executor(
            SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::StrictFailClosed,
            },
            degraded_posture,
            None,
        ));
        state.attach_sandbox_posture(degraded_mgr);

        let err = state
            .commit_saved_document_state_with_continuity(
                sid,
                doc_id,
                switch_epoch,
                None,
                None,
                make_saved_commit_for_continuity_test(base),
            )
            .unwrap_err();
        assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
    }

    #[test]
    fn session_state_enforces_access_and_claim_expiry_and_fires_purge_hooks() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(1_760_000_000, 0).unwrap();

        // 1. Expired Authenticated session transitions to Locked, purges active docs, fires hooks.
        {
            let (_tmp, state, clock, _sid, _doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 300);
            let before = state.session_state();
            assert_eq!(before.status, SessionLifecycleStatus::Authenticated);
            assert_eq!(before.open_document_sessions.len(), 1);

            clock.store(base.timestamp() + 60, Ordering::SeqCst);
            let after = state.session_state();
            assert_eq!(after.status, SessionLifecycleStatus::Locked);
            assert_eq!(after.open_document_sessions.len(), 0);
            assert!(after.session_id.is_none());
            assert_eq!(state.open_document_session_count(), 0);
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 2. Expired PendingTotp session transitions to Unauthenticated and purges handles.
        {
            let (_tmp, state, clock, _sid, _doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 300);
            {
                let mut slot = lock_unpoisoned(&state.session);
                let pending_session = LocalSession {
                    version: SESSION_SCHEMA_VERSION,
                    server_url: "http://127.0.0.1:9".to_owned(),
                    user_id: "usr_pending".to_owned(),
                    username: "pending@veil.test".to_owned(),
                    role: "user".to_owned(),
                    session_id: Uuid::new_v4(),
                    access_token: SecretText::new("pending_token".to_owned()),
                    refresh_token: SecretText::new("pending_refresh".to_owned()),
                    access_expires_at: base + chrono::Duration::seconds(45),
                    refresh_expires_at: base + chrono::Duration::seconds(3600),
                    totp_enrolled: true,
                    step_up_token: None,
                    step_up_verified_at: None,
                    step_up_expires_at: None,
                    active_device_id: None,
                };
                let handle = state.session_registry.register_secret(pending_session);
                *slot = SessionSlot::PendingTotp {
                    handle,
                    user_id: "usr_pending".to_owned(),
                    username: "pending@veil.test".to_owned(),
                    session_id: Uuid::new_v4(),
                    role: "user".to_owned(),
                    totp_enrolled: true,
                    access_expires_at: base + chrono::Duration::seconds(45),
                    active_device_id: None,
                };
            }
            clock.store(base.timestamp() + 45, Ordering::SeqCst);
            let after = state.session_state();
            assert_eq!(after.status, SessionLifecycleStatus::Unauthenticated);
            assert_eq!(after.open_document_sessions.len(), 0);
            assert!(after.user_id.is_none());
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }

        // 3. Expired document claim_expires_at is pruned & purged while live session stays Authenticated.
        {
            let (_tmp, state, clock, sid, _doc_id, _sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 3600, 30);
            clock.store(base.timestamp() + 30, Ordering::SeqCst);
            let after = state.session_state();
            assert_eq!(after.status, SessionLifecycleStatus::Authenticated);
            assert_eq!(after.session_id, Some(sid));
            assert_eq!(after.open_document_sessions.len(), 0);
            assert_eq!(state.open_document_session_count(), 0);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn open_document_session_commit_rejects_and_purges_on_mid_open_expiry() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let base = DateTime::<Utc>::from_timestamp(1_760_000_000, 0).unwrap();
        let ws_id = WorkspaceId::new("ws_unit_1").unwrap();

        let make_candidate_doc = |claim_expires_at: DateTime<Utc>| -> (
            ActiveDocumentSession,
            SharedSecretHandle<ZeroizingPlaintext>,
            Arc<AtomicUsize>,
        ) {
            let doc_id = Uuid::new_v4();
            let doc_registry = PurgeRegistry::new();
            let doc_purge_hits = Arc::new(AtomicUsize::new(0));
            let doc_purge_ref = Arc::clone(&doc_purge_hits);
            doc_registry.register_hook(move |_| {
                doc_purge_ref.fetch_add(1, Ordering::SeqCst);
            });
            let meta = DocumentMetadata::new(
                "mid_open.md".to_owned(),
                "/Docs/mid_open.md".to_owned(),
                "text/markdown".to_owned(),
                1,
                base,
                base,
            )
            .unwrap();
            let plaintext = ZeroizingPlaintext::with_policy(
                b"NEWLY_DOWNLOADED_MID_OPEN_SECRET",
                MemoryLockPolicy::BestEffort,
            )
            .unwrap();
            let meta_handle = doc_registry.register_secret(meta);
            let pt_handle = doc_registry.register_secret(plaintext);
            let pt_probe = pt_handle.clone();
            let summary = OpenDocumentSessionDto {
                document_session_id: doc_id,
                workspace_id: "ws_unit_1".to_owned(),
                resource_id: "res_mid_open".to_owned(),
                opaque_blob_id: "blob_mid_open".to_owned(),
                key_version: 1,
                cipher_suite: "aes-256-gcm".to_owned(),
                claim_id: Uuid::new_v4(),
                server_key_id: "kid_1".to_owned(),
                access_mode: CapabilityAccessMode::Editable,
                watermark_required: false,
                watermark_label: None,
                original_filename: "mid_open.md".to_owned(),
                virtual_path: "/Docs/mid_open.md".to_owned(),
                mime_hint: "text/markdown".to_owned(),
                document_version: 1,
                plaintext_bytes: 32,
                plaintext_sha256: "33".repeat(32),
                created_at: base,
                modified_at: base,
                opened_at: base,
                claim_expires_at,
                key_wrapping_mode: None,
                wk_version: None,
                edit_lease: None,
            };
            let candidate = ActiveDocumentSession {
                summary,
                blob_version: VersionToken::new("v1").unwrap(),
                is_workspace_wrapped: false,
                wrapped_wk_version: None,
                last_persisted_draft_sha256: None,
                last_persisted_editor_revision: None,
                draft_save_lock: Arc::new(tokio::sync::Mutex::new(())),
                save_commit_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                doc_registry,
                _metadata_handle: meta_handle,
                _plaintext_handle: pt_handle,
            };
            (candidate, pt_probe, doc_purge_hits)
        };

        // 1. Mid-open access token expiry: rejects insertion, locks session, purges BOTH
        //    previously open documents AND the newly downloaded candidate document's plaintext.
        {
            let (_tmp, state, clock, sid, _existing_doc_id, sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 60, 300);
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            let display_epoch =
                lock_unpoisoned(&state.active_documents).display_protection_purge_epoch;
            let (candidate, pt_probe, candidate_purge_hits) =
                make_candidate_doc(base + chrono::Duration::seconds(300));

            // Advance clock to exact access_expires_at while the open was in flight.
            clock.store(base.timestamp() + 60, Ordering::SeqCst);

            let err = state
                .commit_opened_document_session(
                    sid,
                    &ws_id,
                    switch_epoch,
                    display_epoch,
                    None,
                    None,
                    candidate,
                )
                .unwrap_err();
            assert!(
                matches!(err, DesktopError::SessionLocked(_)),
                "mid-open access expiry must fail closed with SessionLocked, got: {err:?}"
            );
            assert_eq!(state.open_document_session_count(), 0);
            assert!(matches!(
                *lock_unpoisoned(&state.session),
                SessionSlot::Locked { .. }
            ));
            assert!(sp_hits.load(Ordering::SeqCst) >= 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 1);
            assert!(
                candidate_purge_hits.load(Ordering::SeqCst) >= 1,
                "newly downloaded document PurgeRegistry must fire on commit-time rejection"
            );
            pt_probe.with_lock(|pt| {
                assert!(
                    pt.try_as_slice().is_err(),
                    "newly downloaded plaintext buffer must be zeroized/purged on mid-open expiry"
                );
            });
        }

        // 2. Mid-open capability claim expiry (while session remains valid): rejects insertion
        //    with CapabilityDenied, purges the newly downloaded document, and leaves the active
        //    session + existing non-expired document intact.
        {
            let (_tmp, state, clock, sid, _existing_doc_id, _sp_hits, dc_hits) =
                build_seeded_desktop_state(base, 3600, 300);
            let switch_epoch = lock_unpoisoned(&state.active_documents).workspace_switch_epoch;
            let display_epoch =
                lock_unpoisoned(&state.active_documents).display_protection_purge_epoch;
            let (candidate, pt_probe, candidate_purge_hits) =
                make_candidate_doc(base + chrono::Duration::seconds(30));

            // Advance clock to exact candidate claim_expires_at (before access_expires_at).
            clock.store(base.timestamp() + 30, Ordering::SeqCst);

            let err = state
                .commit_opened_document_session(
                    sid,
                    &ws_id,
                    switch_epoch,
                    display_epoch,
                    None,
                    None,
                    candidate,
                )
                .unwrap_err();
            assert!(
                matches!(err, DesktopError::CapabilityDenied(_)),
                "mid-open claim expiry must fail closed with CapabilityDenied, got: {err:?}"
            );
            assert_eq!(state.open_document_session_count(), 1);
            assert_eq!(dc_hits.load(Ordering::SeqCst), 0);
            assert!(state.is_authenticated_session_active(sid));
            assert!(
                candidate_purge_hits.load(Ordering::SeqCst) >= 1,
                "expired candidate document PurgeRegistry must fire on commit-time rejection"
            );
            pt_probe.with_lock(|pt| {
                assert!(
                    pt.try_as_slice().is_err(),
                    "expired candidate plaintext buffer must be zeroized/purged on rejection"
                );
            });
        }
    }

    #[tokio::test]
    async fn unlock_vault_fails_closed_on_invalid_session_and_inputs() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        // 1. Empty passphrase fails fast with InvalidInput.
        let empty_err = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new(""),
                device_id: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(empty_err, DesktopError::InvalidInput(_)));
        assert_eq!(empty_err.ipc_code(), "invalid_input");

        // 2. Unauthenticated fails closed with NotAuthenticated.
        let unauth_err = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new("valid-pass"),
                device_id: Some("dev_01".to_owned()),
            })
            .await
            .unwrap_err();
        assert!(matches!(unauth_err, DesktopError::NotAuthenticated(_)));
        assert_eq!(unauth_err.ipc_code(), "not_authenticated");

        // 3. PendingTotp fails closed with TotpRequired.
        let base = Utc::now();
        let pending_session = LocalSession {
            version: 1,
            server_url: "http://127.0.0.1:18080".to_owned(),
            user_id: "usr_pending".to_owned(),
            username: "pending@veil.test".to_owned(),
            session_id: Uuid::new_v4(),
            role: "user".to_owned(),
            access_token: SecretText::new("pending-access"),
            refresh_token: SecretText::new("pending-refresh"),
            access_expires_at: base + chrono::Duration::seconds(600),
            refresh_expires_at: base + chrono::Duration::seconds(3600),
            totp_enrolled: true,
            step_up_token: None,
            step_up_verified_at: None,
            step_up_expires_at: None,
            active_device_id: Some("dev_01".to_owned()),
        };
        let pending_sid = pending_session.session_id;
        let pending_handle = state.session_registry.register_secret(pending_session);
        *lock_unpoisoned(&state.session) = SessionSlot::PendingTotp {
            handle: pending_handle,
            user_id: "usr_pending".to_owned(),
            username: "pending@veil.test".to_owned(),
            session_id: pending_sid,
            role: "user".to_owned(),
            totp_enrolled: true,
            access_expires_at: base + chrono::Duration::seconds(600),
            active_device_id: Some("dev_01".to_owned()),
        };
        let totp_err = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new("valid-pass"),
                device_id: Some("dev_01".to_owned()),
            })
            .await
            .unwrap_err();
        assert!(matches!(totp_err, DesktopError::TotpRequired(_)));
        assert_eq!(totp_err.ipc_code(), "totp_required");

        // 4. Locked fails closed with SessionLocked.
        let _ = state.lock_session();
        let locked_err = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new("valid-pass"),
                device_id: Some("dev_01".to_owned()),
            })
            .await
            .unwrap_err();
        assert!(matches!(locked_err, DesktopError::SessionLocked(_)));
        assert_eq!(locked_err.ipc_code(), "session_locked");
    }

    #[tokio::test]
    async fn step_up_valid_and_vault_unlocked_respect_clock_expiry_and_zeroization() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let (_tmp, state, clock, sid, _doc_id, _sp_hits, _dc_hits) =
            build_seeded_desktop_state(base, 600, 900);

        // Set step_up_expires_at to 300s (5 min) while access_expires_at is 600s.
        let step_up_exp = base + chrono::Duration::seconds(300);
        let kp = veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vault_handle = state
            .session_registry
            .register_secret(UnlockedDeviceKeypair::Hybrid(Box::new(kp)));
        {
            let mut slot = lock_unpoisoned(&state.session);
            if let SessionSlot::Authenticated {
                step_up_expires_at,
                unlocked_vault,
                ..
            } = &mut *slot
            {
                *step_up_expires_at = Some(step_up_exp);
                *unlocked_vault = Some((
                    DeviceId::new("dev_expiry_test").unwrap(),
                    vault_handle.clone(),
                ));
            }
        }

        // Before 300s: both step_up_valid and vault_unlocked are true.
        let snap1 = state.session_state();
        assert!(snap1.step_up_valid);
        assert!(snap1.vault_unlocked);
        assert!(!vault_handle.is_purged());

        // Missing keystore config error when authenticated for non-existent device.
        let cfg_err = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new("passphrase"),
                device_id: Some("dev_missing_ks".to_owned()),
            })
            .await
            .unwrap_err();
        assert!(matches!(cfg_err, DesktopError::Config(_)));
        // Vault remains unlocked after failed config lookup.
        assert!(state.session_state().vault_unlocked);

        // Advance clock to 300s (step-up expired, access token still valid).
        clock.store(base.timestamp() + 300, Ordering::SeqCst);
        let snap2 = state.session_state();
        assert_eq!(snap2.status, SessionLifecycleStatus::Authenticated);
        assert!(
            !snap2.step_up_valid,
            "step_up_valid must flip to false once step_up_expires_at <= now"
        );
        assert!(
            snap2.vault_unlocked,
            "vault remains unlocked until access token expires or session locks"
        );
        assert!(state.is_authenticated_session_active(sid));

        // Advance clock to 600s (access token expired): transitions to Locked and purges vault!
        clock.store(base.timestamp() + 600, Ordering::SeqCst);
        let snap3 = state.session_state();
        assert_eq!(snap3.status, SessionLifecycleStatus::Locked);
        assert!(!snap3.vault_unlocked);
        assert!(!snap3.step_up_valid);
        assert!(
            vault_handle.is_purged(),
            "access-token expiry must immediately zeroize unlocked_vault in RAM"
        );
    }

    #[tokio::test]
    async fn purge_documents_for_display_protection_loss_zeroizes_unlocked_vault() {
        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let (_tmp, state, _clock, _sid, _doc_id, _sp_hits, _dc_hits) =
            build_seeded_desktop_state(base, 600, 900);

        let kp = veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vault_handle = state
            .session_registry
            .register_secret(UnlockedDeviceKeypair::Hybrid(Box::new(kp)));
        {
            let mut slot = lock_unpoisoned(&state.session);
            if let SessionSlot::Authenticated { unlocked_vault, .. } = &mut *slot {
                *unlocked_vault = Some((
                    DeviceId::new("dev_display_loss").unwrap(),
                    vault_handle.clone(),
                ));
            }
        }

        assert!(state.session_state().vault_unlocked);
        assert!(!vault_handle.is_purged());

        let summary = state.purge_documents_for_display_protection_loss();

        assert!(
            vault_handle.is_purged(),
            "display-protection loss must immediately zeroize unlocked_vault in RAM"
        );
        assert!(
            !state.session_state().vault_unlocked,
            "session_state().vault_unlocked must flip to false after display-protection loss"
        );
        assert!(
            summary.purged_secret_targets >= 1,
            "purged_secret_targets must include the zeroized unlocked_vault handle"
        );
        assert_eq!(summary.purged_document_sessions, 1);
    }

    #[tokio::test]
    async fn verify_totp_fails_closed_on_expired_session_without_network_call() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let (_tmp, state, clock, _sid, _doc_id, _sp_hits, _dc_hits) =
            build_seeded_desktop_state(base, 300, 900);

        let kp = veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vault_handle = state
            .session_registry
            .register_secret(UnlockedDeviceKeypair::Hybrid(Box::new(kp)));
        {
            let mut slot = lock_unpoisoned(&state.session);
            if let SessionSlot::Authenticated { unlocked_vault, .. } = &mut *slot {
                *unlocked_vault = Some((
                    DeviceId::new("dev_totp_expiry").unwrap(),
                    vault_handle.clone(),
                ));
            }
        }

        // 1. Expired Authenticated session fails closed pre-await with SessionLocked and purges vault.
        clock.store(base.timestamp() + 300, Ordering::SeqCst);
        let err = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new("123456"),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, DesktopError::SessionLocked(_)));
        assert_eq!(err.ipc_code(), "session_locked");
        assert_eq!(state.session_state().status, SessionLifecycleStatus::Locked);
        assert!(!state.session_state().vault_unlocked);
        assert!(
            vault_handle.is_purged(),
            "expired Authenticated session must purge unlocked_vault on verify_totp"
        );

        // 2. Expired PendingTotp session also fails closed pre-await and purges its token handle.
        let pending_sid = Uuid::new_v4();
        let pending_session = LocalSession {
            version: 1,
            server_url: "http://127.0.0.1:18080".to_owned(),
            user_id: "user_pending".to_owned(),
            username: "pending@veil.test".to_owned(),
            session_id: pending_sid,
            role: "member".to_owned(),
            access_token: SecretText::new("pending-access"),
            refresh_token: SecretText::new("pending-refresh"),
            access_expires_at: base + chrono::Duration::seconds(100),
            refresh_expires_at: base + chrono::Duration::seconds(900),
            totp_enrolled: true,
            step_up_token: None,
            step_up_verified_at: None,
            step_up_expires_at: None,
            active_device_id: Some("dev_pending".to_owned()),
        };
        let pending_handle = state.session_registry.register_secret(pending_session);
        {
            let mut slot = lock_unpoisoned(&state.session);
            *slot = SessionSlot::PendingTotp {
                handle: pending_handle.clone(),
                user_id: "user_pending".to_owned(),
                username: "pending@veil.test".to_owned(),
                session_id: pending_sid,
                role: "member".to_owned(),
                totp_enrolled: true,
                access_expires_at: base + chrono::Duration::seconds(100),
                active_device_id: Some("dev_pending".to_owned()),
            };
        }
        let pending_err = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new("654321"),
            })
            .await
            .unwrap_err();
        assert!(matches!(pending_err, DesktopError::SessionLocked(_)));
        assert_eq!(pending_err.ipc_code(), "session_locked");
        assert_eq!(state.session_state().status, SessionLifecycleStatus::Locked);
        assert!(
            pending_handle.is_purged(),
            "expired PendingTotp session must purge its token handle on verify_totp"
        );
    }

    #[test]
    fn multi_tab_single_doc_close_zeroizes_only_target_and_purge_all_sessions_scrubs_siblings() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        let closed_hook_ids: Arc<Mutex<Vec<Uuid>>> = Arc::new(Mutex::new(Vec::new()));
        let hook_sink = Arc::clone(&closed_hook_ids);
        state.register_document_close_hook(move |doc_id| {
            lock_unpoisoned(&hook_sink).push(doc_id);
            1
        });

        let (_doc_a, meta_a, pt_a) = state.insert_test_document_session(b"TAB_A_PLAINTEXT");
        let (doc_b, meta_b, pt_b) = state.insert_test_document_session(b"TAB_B_PLAINTEXT");
        let (_doc_c, meta_c, pt_c) = state.insert_test_document_session(b"TAB_C_PLAINTEXT");
        assert_eq!(state.open_document_session_count(), 3);

        // Close ONLY doc_b: doc_b is zeroized, hook fires ONLY for doc_b, siblings stay intact.
        let close_b = state.close_document_session(doc_b).unwrap();
        assert!(close_b.closed);
        assert_eq!(close_b.remaining_open_sessions, 2);
        assert!(pt_b.is_purged());
        assert!(meta_b.is_purged());
        assert!(!pt_a.is_purged());
        assert!(!meta_a.is_purged());
        assert!(!pt_c.is_purged());
        assert!(!meta_c.is_purged());
        assert_eq!(*lock_unpoisoned(&closed_hook_ids), vec![doc_b]);
        assert_eq!(state.open_document_session_count(), 2);

        // Canonical purge_all_sessions() zeroizes remaining doc_a and doc_c.
        let purge_summary = state.purge_all_sessions();
        assert_eq!(purge_summary.purged_document_sessions, 2);
        assert!(purge_summary.purged_secret_targets >= 4);
        assert_eq!(state.open_document_session_count(), 0);
        assert!(pt_a.is_purged());
        assert!(meta_a.is_purged());
        assert!(pt_c.is_purged());
        assert!(meta_c.is_purged());
    }

    type PauseGatePair = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);
    type PauseGate = Arc<Mutex<Option<PauseGatePair>>>;

    type RefreshErrorSpec = (axum::http::StatusCode, String, String);

    struct RefreshMockConfig {
        user_id: String,
        session_id: Uuid,
        role: String,
        totp_enrolled: bool,
        access_ttl_secs: i64,
        refresh_ttl_secs: i64,
        clock_unix: Arc<std::sync::atomic::AtomicI64>,
        request_count: Arc<std::sync::atomic::AtomicUsize>,
        seen_tokens: Arc<Mutex<Vec<String>>>,
        seen_logout_auths: Arc<Mutex<Vec<String>>>,
        override_user_id: Arc<Mutex<Option<String>>>,
        override_session_id: Arc<Mutex<Option<Uuid>>>,
        override_access_token: Arc<Mutex<Option<String>>>,
        override_refresh_token: Arc<Mutex<Option<String>>>,
        override_access_ttl_secs: Arc<Mutex<Option<i64>>>,
        override_refresh_ttl_secs: Arc<Mutex<Option<i64>>>,
        error_response: Arc<Mutex<Option<RefreshErrorSpec>>>,
        pause_gate: PauseGate,
        totp_pause_gate: PauseGate,
    }

    #[derive(Deserialize)]
    struct MockRefreshBody {
        refresh_token: String,
    }

    #[allow(clippy::too_many_lines)]
    async fn spawn_refresh_mock_server(
        cfg: Arc<RefreshMockConfig>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use axum::response::IntoResponse;
        use std::net::Ipv4Addr;
        use std::sync::atomic::Ordering;

        let refresh_cfg = Arc::clone(&cfg);
        let totp_cfg = Arc::clone(&cfg);
        let logout_cfg = Arc::clone(&cfg);
        let app = axum::Router::new()
            .route(
                "/v1/auth/refresh",
                axum::routing::post(move |axum::Json(body): axum::Json<MockRefreshBody>| {
                    let cfg = Arc::clone(&refresh_cfg);
                    async move {
                        let seq = cfg.request_count.fetch_add(1, Ordering::SeqCst) + 1;
                        lock_unpoisoned(&cfg.seen_tokens).push(body.refresh_token);

                        let gate = lock_unpoisoned(&cfg.pause_gate).take();
                        if let Some((entered, release)) = gate {
                            entered.notify_one();
                            release.notified().await;
                        }

                        if let Some((status, code, message)) =
                            lock_unpoisoned(&cfg.error_response).clone()
                        {
                            return (
                                status,
                                axum::Json(serde_json::json!({
                                    "error": {
                                        "code": code,
                                        "message": message,
                                    }
                                })),
                            )
                                .into_response();
                        }

                        let now = DateTime::<Utc>::from_timestamp(
                            cfg.clock_unix.load(Ordering::SeqCst),
                            0,
                        )
                        .unwrap();
                        let resp_user_id = lock_unpoisoned(&cfg.override_user_id)
                            .clone()
                            .unwrap_or_else(|| cfg.user_id.clone());
                        let resp_session_id =
                            lock_unpoisoned(&cfg.override_session_id).unwrap_or(cfg.session_id);
                        let resp_access_token = lock_unpoisoned(&cfg.override_access_token)
                            .clone()
                            .unwrap_or_else(|| format!("rotated-access-token-{seq}"));
                        let resp_refresh_token = lock_unpoisoned(&cfg.override_refresh_token)
                            .clone()
                            .unwrap_or_else(|| format!("rotated-refresh-token-{seq}"));
                        let access_ttl_secs = lock_unpoisoned(&cfg.override_access_ttl_secs)
                            .unwrap_or(cfg.access_ttl_secs);
                        let refresh_ttl_secs = lock_unpoisoned(&cfg.override_refresh_ttl_secs)
                            .unwrap_or(cfg.refresh_ttl_secs);
                        let access_expires_at = now + chrono::Duration::seconds(access_ttl_secs);
                        let refresh_expires_at = now + chrono::Duration::seconds(refresh_ttl_secs);

                        axum::Json(serde_json::json!({
                            "user_id": resp_user_id,
                            "session_id": resp_session_id,
                            "role": cfg.role,
                            "access_token": resp_access_token,
                            "refresh_token": resp_refresh_token,
                            "expires_in": access_ttl_secs.max(0),
                            "access_expires_at": access_expires_at,
                            "refresh_expires_at": refresh_expires_at,
                            "totp_enrolled": cfg.totp_enrolled,
                        }))
                        .into_response()
                    }
                }),
            )
            .route(
                "/v1/auth/totp/verify",
                axum::routing::post(move || {
                    let cfg = Arc::clone(&totp_cfg);
                    async move {
                        let gate = lock_unpoisoned(&cfg.totp_pause_gate).take();
                        if let Some((entered, release)) = gate {
                            entered.notify_one();
                            release.notified().await;
                        }
                        let now = DateTime::<Utc>::from_timestamp(
                            cfg.clock_unix.load(Ordering::SeqCst),
                            0,
                        )
                        .unwrap();
                        axum::Json(serde_json::json!({
                            "step_up_token": "fresh-step-up-token-after-race",
                            "expires_in": 1800,
                            "verified_at": now,
                            "expires_at": now + chrono::Duration::seconds(1800),
                            "totp_confirmed": true,
                        }))
                    }
                }),
            )
            .route(
                "/v1/auth/logout",
                axum::routing::post(move |headers: axum::http::HeaderMap, body: String| {
                    let cfg = Arc::clone(&logout_cfg);
                    async move {
                        let auth_hdr = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let entry = if auth_hdr.is_empty() {
                            format!("body:{body}")
                        } else {
                            auth_hdr
                        };
                        lock_unpoisoned(&cfg.seen_logout_auths).push(entry);
                        axum::Json(serde_json::json!({ "revoked": true }))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    struct SeededRefreshHarness {
        _tmp: tempfile::TempDir,
        state: Arc<DesktopAppState>,
        clock_unix: Arc<std::sync::atomic::AtomicI64>,
        session_id: Uuid,
        session_handle: SharedSecretHandle<LocalSession>,
        vault_handle: SharedSecretHandle<UnlockedDeviceKeypair>,
        pt_handle: SharedSecretHandle<ZeroizingPlaintext>,
        mock_cfg: Arc<RefreshMockConfig>,
        server_handle: tokio::task::JoinHandle<()>,
    }

    #[allow(clippy::too_many_lines)]
    async fn build_refresh_harness(
        base_time: DateTime<Utc>,
        access_ttl_secs: i64,
        refresh_ttl_secs: i64,
    ) -> SeededRefreshHarness {
        use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let clock_unix = Arc::new(AtomicI64::new(base_time.timestamp()));
        let session_id = Uuid::new_v4();
        let mock_cfg = Arc::new(RefreshMockConfig {
            user_id: "usr_refresh_test".to_owned(),
            session_id,
            role: "user".to_owned(),
            totp_enrolled: true,
            access_ttl_secs: 900,
            refresh_ttl_secs: 7200,
            clock_unix: Arc::clone(&clock_unix),
            request_count: Arc::new(AtomicUsize::new(0)),
            seen_tokens: Arc::new(Mutex::new(Vec::new())),
            seen_logout_auths: Arc::new(Mutex::new(Vec::new())),
            override_user_id: Arc::new(Mutex::new(None)),
            override_session_id: Arc::new(Mutex::new(None)),
            override_access_token: Arc::new(Mutex::new(None)),
            override_refresh_token: Arc::new(Mutex::new(None)),
            override_access_ttl_secs: Arc::new(Mutex::new(None)),
            override_refresh_ttl_secs: Arc::new(Mutex::new(None)),
            error_response: Arc::new(Mutex::new(None)),
            pause_gate: Arc::new(Mutex::new(None)),
            totp_pause_gate: Arc::new(Mutex::new(None)),
        });
        let (server_url, server_handle) = spawn_refresh_mock_server(Arc::clone(&mock_cfg)).await;

        let clock_ref = Arc::clone(&clock_unix);
        let clock: CliClock = Arc::new(move || {
            DateTime::<Utc>::from_timestamp(clock_ref.load(Ordering::SeqCst), 0).unwrap()
        });
        let cfg = DesktopRuntimeConfig {
            server_url: server_url.clone(),
            nextcloud_url: "http://127.0.0.1:18088".to_owned(),
            config_dir: tmp.path().join("cfg"),
            sync_root: Some(tmp.path().join("sync")),
            storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
            sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
            pinned_capability_key_fingerprint: None,
            kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
            require_blob_commitments: false,
            keystore_memory_lock_policy: MemoryLockPolicy::BestEffort,
        };
        let state = Arc::new(DesktopAppState::with_clock(cfg, clock).unwrap());

        let access_expires_at = base_time + chrono::Duration::seconds(access_ttl_secs);
        let refresh_expires_at = base_time + chrono::Duration::seconds(refresh_ttl_secs);
        let step_up_expires_at = base_time + chrono::Duration::seconds(1800);
        let local_session = LocalSession {
            version: 1,
            server_url,
            user_id: "usr_refresh_test".to_owned(),
            username: "refresh@veil.test".to_owned(),
            session_id,
            role: "user".to_owned(),
            access_token: SecretText::new("initial-access-token".to_owned()),
            refresh_token: SecretText::new("initial-refresh-token".to_owned()),
            access_expires_at,
            refresh_expires_at,
            totp_enrolled: true,
            step_up_token: Some(SecretText::new("step-up-token-sentinel".to_owned())),
            step_up_verified_at: Some(base_time),
            step_up_expires_at: Some(step_up_expires_at),
            active_device_id: Some("dev_refresh_test".to_owned()),
        };
        let session_handle = state.session_registry.register_secret(local_session);

        let kp = veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vault_handle = state
            .session_registry
            .register_secret(UnlockedDeviceKeypair::Hybrid(Box::new(kp)));

        *lock_unpoisoned(&state.session) = SessionSlot::Authenticated {
            handle: session_handle.clone(),
            user_id: "usr_refresh_test".to_owned(),
            username: "refresh@veil.test".to_owned(),
            session_id,
            role: "user".to_owned(),
            totp_enrolled: true,
            totp_verified: true,
            access_expires_at,
            refresh_expires_at,
            refresh_epoch: 0,
            step_up_expires_at: Some(step_up_expires_at),
            active_device_id: Some("dev_refresh_test".to_owned()),
            unlocked_vault: Some((
                DeviceId::new("dev_refresh_test").unwrap(),
                vault_handle.clone(),
            )),
        };

        let (doc_id, _meta_handle, pt_handle) =
            state.insert_test_document_session(b"OPEN_DOC_SURVIVES_REFRESH");
        if let Some(doc) = lock_unpoisoned(&state.active_documents)
            .docs
            .get_mut(&doc_id)
        {
            doc.summary.claim_expires_at = base_time + chrono::Duration::seconds(3600);
        }

        SeededRefreshHarness {
            _tmp: tmp,
            state,
            clock_unix,
            session_id,
            session_handle,
            vault_handle,
            pt_handle,
            mock_cfg,
            server_handle,
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn refresh_session_rotates_tokens_in_place_preserving_vault_step_up_and_open_docs() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let harness = build_refresh_harness(base, 120, 3600).await;

        let before = harness.state.session_state();
        assert_eq!(before.status, SessionLifecycleStatus::Authenticated);
        assert_eq!(
            before.access_expires_at,
            Some(base + chrono::Duration::seconds(120))
        );
        assert_eq!(
            before.refresh_expires_at,
            Some(base + chrono::Duration::seconds(3600))
        );
        assert!(before.vault_unlocked);
        assert!(before.step_up_valid);
        assert_eq!(before.open_document_sessions.len(), 1);

        // Advance clock by 60s and refresh while access token is still valid.
        let t1 = base + chrono::Duration::seconds(60);
        harness.clock_unix.store(t1.timestamp(), Ordering::SeqCst);

        let after = harness.state.refresh_session().await.unwrap();
        assert_eq!(after.status, SessionLifecycleStatus::Authenticated);
        assert_eq!(after.session_id, Some(harness.session_id));
        assert_eq!(
            after.access_expires_at,
            Some(t1 + chrono::Duration::seconds(900))
        );
        assert_eq!(
            after.refresh_expires_at,
            Some(t1 + chrono::Duration::seconds(7200))
        );
        assert!(after.vault_unlocked);
        assert!(after.step_up_valid);
        assert_eq!(after.open_document_sessions.len(), 1);
        assert!(!harness.vault_handle.is_purged());
        assert!(!harness.pt_handle.is_purged());

        // Verify tokens rotated in place on the existing `LocalSession` handle while step-up stayed intact.
        harness.session_handle.with_lock(|s| {
            assert_eq!(s.access_token.expose_secret(), "rotated-access-token-1");
            assert_eq!(s.refresh_token.expose_secret(), "rotated-refresh-token-1");
            assert_eq!(
                s.step_up_token.as_ref().map(SecretText::expose_secret),
                Some("step-up-token-sentinel")
            );
            assert_eq!(s.access_expires_at, t1 + chrono::Duration::seconds(900));
            assert_eq!(s.refresh_expires_at, t1 + chrono::Duration::seconds(7200));
        });

        // Verify serialized DTO contains `refresh_expires_at` metadata and ZERO raw token bytes.
        let serialized = serde_json::to_string(&after).unwrap();
        assert!(serialized.contains("\"refresh_expires_at\""));
        for secret in [
            "initial-access-token",
            "initial-refresh-token",
            "rotated-access-token-1",
            "rotated-refresh-token-1",
            "step-up-token-sentinel",
        ] {
            assert!(
                !serialized.contains(secret),
                "SessionStateDto JSON must never expose secret token `{secret}`"
            );
        }

        // Also verify refresh succeeds when `access_expires_at <= now < refresh_expires_at`.
        let t2 = t1 + chrono::Duration::seconds(1000);
        harness.clock_unix.store(t2.timestamp(), Ordering::SeqCst);
        let recovered = harness.state.refresh_session().await.unwrap();
        assert_eq!(recovered.status, SessionLifecycleStatus::Authenticated);
        assert_eq!(
            recovered.access_expires_at,
            Some(t2 + chrono::Duration::seconds(900))
        );
        assert!(recovered.vault_unlocked);
        assert_eq!(recovered.open_document_sessions.len(), 1);
        harness.session_handle.with_lock(|s| {
            assert_eq!(s.access_token.expose_secret(), "rotated-access-token-2");
            assert_eq!(s.refresh_token.expose_secret(), "rotated-refresh-token-2");
        });

        harness.server_handle.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn refresh_session_enforces_session_continuity_and_discards_tokens_on_midflight_change() {
        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();

        // (a) `lock_session()` while refresh is paused in flight.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            *lock_unpoisoned(&harness.mock_cfg.pause_gate) =
                Some((Arc::clone(&entered), Arc::clone(&release)));

            let state_clone = Arc::clone(&harness.state);
            let task = tokio::spawn(async move { state_clone.refresh_session().await });
            entered.notified().await;

            let _ = harness.state.lock_session();
            release.notify_one();

            let err = task.await.unwrap().unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            harness.server_handle.abort();
        }

        // (b) `logout()` while refresh is paused in flight.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            *lock_unpoisoned(&harness.mock_cfg.pause_gate) =
                Some((Arc::clone(&entered), Arc::clone(&release)));

            let state_clone = Arc::clone(&harness.state);
            let task = tokio::spawn(async move { state_clone.refresh_session().await });
            entered.notified().await;

            let _ = harness.state.logout().await.unwrap();
            release.notify_one();

            let err = task.await.unwrap().unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Unauthenticated
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            harness.server_handle.abort();
        }

        // (c) Session switches to a different `session_id` while refresh is paused in flight.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            *lock_unpoisoned(&harness.mock_cfg.pause_gate) =
                Some((Arc::clone(&entered), Arc::clone(&release)));

            let state_clone = Arc::clone(&harness.state);
            let task = tokio::spawn(async move { state_clone.refresh_session().await });
            entered.notified().await;

            let replacement_sid = Uuid::new_v4();
            let replacement_access_exp = base + chrono::Duration::seconds(500);
            let replacement_refresh_exp = base + chrono::Duration::seconds(4000);
            let replacement_session = LocalSession {
                version: 1,
                server_url: harness.state.api.base_url().to_owned(),
                user_id: "usr_other".to_owned(),
                username: "other@veil.test".to_owned(),
                session_id: replacement_sid,
                role: "admin".to_owned(),
                access_token: SecretText::new("replacement-access".to_owned()),
                refresh_token: SecretText::new("replacement-refresh".to_owned()),
                access_expires_at: replacement_access_exp,
                refresh_expires_at: replacement_refresh_exp,
                totp_enrolled: true,
                step_up_token: None,
                step_up_verified_at: None,
                step_up_expires_at: None,
                active_device_id: None,
            };
            let replacement_handle = harness
                .state
                .session_registry
                .register_secret(replacement_session);
            *lock_unpoisoned(&harness.state.session) = SessionSlot::Authenticated {
                handle: replacement_handle.clone(),
                user_id: "usr_other".to_owned(),
                username: "other@veil.test".to_owned(),
                session_id: replacement_sid,
                role: "admin".to_owned(),
                totp_enrolled: true,
                totp_verified: false,
                access_expires_at: replacement_access_exp,
                refresh_expires_at: replacement_refresh_exp,
                refresh_epoch: 0,
                step_up_expires_at: None,
                active_device_id: None,
                unlocked_vault: None,
            };
            release.notify_one();

            let err = task.await.unwrap().unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            let snap = harness.state.session_state();
            assert_eq!(snap.session_id, Some(replacement_sid));
            assert_eq!(snap.access_expires_at, Some(replacement_access_exp));
            replacement_handle.with_lock(|s| {
                assert_eq!(s.access_token.expose_secret(), "replacement-access");
                assert_eq!(s.refresh_token.expose_secret(), "replacement-refresh");
            });
            harness.server_handle.abort();
        }

        // (d) Server returns mismatched `session_id` or `user_id` -> `SecurityPolicyViolation`.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            *lock_unpoisoned(&harness.mock_cfg.override_session_id) = Some(Uuid::new_v4());
            let session_mismatch_err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(
                session_mismatch_err,
                DesktopError::SecurityPolicyViolation(_)
            ));
            assert_eq!(session_mismatch_err.ipc_code(), "security_policy_violation");

            *lock_unpoisoned(&harness.mock_cfg.override_session_id) = None;
            *lock_unpoisoned(&harness.mock_cfg.override_user_id) = Some("usr_wrong".to_owned());
            let user_mismatch_err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(
                user_mismatch_err,
                DesktopError::SecurityPolicyViolation(_)
            ));

            // Existing session tokens remained intact.
            harness.session_handle.with_lock(|s| {
                assert_eq!(s.access_token.expose_secret(), "initial-access-token");
                assert_eq!(s.refresh_token.expose_secret(), "initial-refresh-token");
            });
            harness.server_handle.abort();
        }
    }

    #[tokio::test]
    async fn refresh_session_serializes_concurrent_calls_single_flight_without_token_reuse() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let harness = build_refresh_harness(base, 300, 3600).await;

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *lock_unpoisoned(&harness.mock_cfg.pause_gate) =
            Some((Arc::clone(&entered), Arc::clone(&release)));

        let s1 = Arc::clone(&harness.state);
        let s2 = Arc::clone(&harness.state);
        let s3 = Arc::clone(&harness.state);

        let t1 = tokio::spawn(async move { s1.refresh_session().await });
        entered.notified().await;

        let t2 = tokio::spawn(async move { s2.refresh_session().await });
        let t3 = tokio::spawn(async move { s3.refresh_session().await });
        // Yield several times so t2 and t3 reach `self.refresh_lock.lock().await`.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        release.notify_one();

        let (r1, r2, r3) = tokio::join!(t1, t2, t3);
        let dto1 = r1.unwrap().unwrap();
        let dto2 = r2.unwrap().unwrap();
        let dto3 = r3.unwrap().unwrap();

        let expected_access = base + chrono::Duration::seconds(900);
        let expected_refresh = base + chrono::Duration::seconds(7200);
        for dto in [&dto1, &dto2, &dto3] {
            assert_eq!(dto.status, SessionLifecycleStatus::Authenticated);
            assert_eq!(dto.access_expires_at, Some(expected_access));
            assert_eq!(dto.refresh_expires_at, Some(expected_refresh));
        }
        assert_eq!(
            harness.mock_cfg.request_count.load(Ordering::SeqCst),
            1,
            "overlapping concurrent refresh_session calls must coalesce into 1 HTTP request"
        );

        // Subsequent sequential refresh must send the newly rotated token `rotated-refresh-token-1`.
        let _dto4 = harness.state.refresh_session().await.unwrap();
        assert_eq!(harness.mock_cfg.request_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            *lock_unpoisoned(&harness.mock_cfg.seen_tokens),
            vec![
                "initial-refresh-token".to_owned(),
                "rotated-refresh-token-1".to_owned()
            ]
        );

        harness.server_handle.abort();
    }

    #[tokio::test]
    async fn refresh_session_rejects_unauthenticated_pending_totp_locked_and_expired_refresh() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();

        // 1. Unauthenticated -> NotAuthenticated, 0 HTTP calls.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            *lock_unpoisoned(&harness.state.session) = SessionSlot::Unauthenticated;
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::NotAuthenticated(_)));
            assert_eq!(err.ipc_code(), "not_authenticated");
            assert_eq!(harness.mock_cfg.request_count.load(Ordering::SeqCst), 0);
            harness.server_handle.abort();
        }

        // 2. PendingTotp -> TotpRequired, 0 HTTP calls.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            *lock_unpoisoned(&harness.state.session) = SessionSlot::PendingTotp {
                handle: harness.session_handle.clone(),
                user_id: "usr_refresh_test".to_owned(),
                username: "refresh@veil.test".to_owned(),
                session_id: harness.session_id,
                role: "user".to_owned(),
                totp_enrolled: true,
                access_expires_at: base + chrono::Duration::seconds(300),
                active_device_id: Some("dev_refresh_test".to_owned()),
            };
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::TotpRequired(_)));
            assert_eq!(err.ipc_code(), "totp_required");
            assert_eq!(harness.mock_cfg.request_count.load(Ordering::SeqCst), 0);
            harness.server_handle.abort();
        }

        // 3. Locked -> SessionLocked, 0 HTTP calls.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            let _ = harness.state.lock_session();
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(err.ipc_code(), "session_locked");
            assert_eq!(harness.mock_cfg.request_count.load(Ordering::SeqCst), 0);
            harness.server_handle.abort();
        }

        // 4. Refresh expired while access token is still valid -> SessionLocked, 0 HTTP calls,
        //    session remains Authenticated with open docs intact until access expires.
        {
            let harness = build_refresh_harness(base, 300, 100).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(150)).timestamp(),
                Ordering::SeqCst,
            );
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(harness.mock_cfg.request_count.load(Ordering::SeqCst), 0);
            let snap = harness.state.session_state();
            assert_eq!(snap.status, SessionLifecycleStatus::Authenticated);
            assert_eq!(snap.open_document_sessions.len(), 1);
            assert!(!harness.vault_handle.is_purged());
            harness.server_handle.abort();
        }

        // 5. Refresh expired AND access expired -> SessionLocked, 0 HTTP calls, atomically purges/locks.
        {
            let harness = build_refresh_harness(base, 120, 200).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(200)).timestamp(),
                Ordering::SeqCst,
            );
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(harness.mock_cfg.request_count.load(Ordering::SeqCst), 0);
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }
    }

    #[tokio::test]
    async fn verify_totp_racing_refresh_session_preserves_rotated_tokens_and_step_up() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let old_access_expires_at = base + chrono::Duration::seconds(300);
        let harness = build_refresh_harness(base, 300, 3600).await;

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *lock_unpoisoned(&harness.mock_cfg.totp_pause_gate) =
            Some((Arc::clone(&entered), Arc::clone(&release)));

        let totp_state = Arc::clone(&harness.state);
        let totp_task = tokio::spawn(async move {
            totp_state
                .verify_totp(VerifyTotpRequest {
                    code: SecretText::new("123456".to_owned()),
                })
                .await
        });

        // Wait until `verify_totp` is paused mid-flight inside POST /v1/auth/totp/verify.
        entered.notified().await;

        // While `verify_totp` is paused, run `refresh_session()` to completion at T+250s,
        // rotating initial tokens -> (rotated-access-token-1, rotated-refresh-token-1).
        let refresh_now = base + chrono::Duration::seconds(250);
        harness
            .clock_unix
            .store(refresh_now.timestamp(), Ordering::SeqCst);
        let refreshed_dto = harness.state.refresh_session().await.unwrap();
        let new_access_expires_at = refresh_now + chrono::Duration::seconds(900);
        let new_refresh_expires_at = refresh_now + chrono::Duration::seconds(7200);
        assert_eq!(refreshed_dto.status, SessionLifecycleStatus::Authenticated);
        assert_eq!(refreshed_dto.access_expires_at, Some(new_access_expires_at));
        assert_eq!(
            refreshed_dto.refresh_expires_at,
            Some(new_refresh_expires_at)
        );

        // Advance clock strictly past `old_access_expires_at` (T+300s) while still well
        // before `new_access_expires_at` (T+1150s), then release `verify_totp`.
        let post_old_expiry_now = old_access_expires_at + chrono::Duration::seconds(10);
        assert!(post_old_expiry_now > old_access_expires_at);
        assert!(post_old_expiry_now < new_access_expires_at);
        harness
            .clock_unix
            .store(post_old_expiry_now.timestamp(), Ordering::SeqCst);
        release.notify_one();

        let after_totp = totp_task.await.unwrap().unwrap();
        assert_eq!(after_totp.status, SessionLifecycleStatus::Authenticated);
        assert!(after_totp.totp_verified);
        assert!(after_totp.step_up_valid);
        assert_eq!(after_totp.access_expires_at, Some(new_access_expires_at));
        assert_eq!(after_totp.refresh_expires_at, Some(new_refresh_expires_at));
        assert_eq!(after_totp.open_document_sessions.len(), 1);

        // Verify live `handle` retains the rotated tokens + new step-up token, and that
        // vault + open docs remain completely intact and unpurged.
        harness.session_handle.with_lock(|session| {
            assert!(!session.is_purged());
            assert_eq!(
                session.access_token.expose_secret(),
                "rotated-access-token-1"
            );
            assert_eq!(
                session.refresh_token.expose_secret(),
                "rotated-refresh-token-1"
            );
            assert_eq!(session.access_expires_at, new_access_expires_at);
            assert_eq!(session.refresh_expires_at, new_refresh_expires_at);
            assert_eq!(
                session
                    .step_up_token
                    .as_ref()
                    .map(SecretText::expose_secret),
                Some("fresh-step-up-token-after-race")
            );
        });
        assert!(!harness.vault_handle.is_purged());
        assert!(!harness.pt_handle.is_purged());
        assert_eq!(harness.state.open_document_session_count(), 1);

        // Follow-up refresh MUST send `rotated-refresh-token-1` (never reusing initial token).
        let follow_up = harness.state.refresh_session().await.unwrap();
        assert_eq!(follow_up.status, SessionLifecycleStatus::Authenticated);
        assert_eq!(
            *lock_unpoisoned(&harness.mock_cfg.seen_tokens),
            vec![
                "initial-refresh-token".to_owned(),
                "rotated-refresh-token-1".to_owned(),
            ]
        );

        harness.server_handle.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn refresh_session_purges_expired_session_on_failed_refresh_and_preserves_unexpired_transient_failure()
     {
        use axum::http::StatusCode;
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();

        // 1. Transient 500 while `now < access_expires_at` must preserve live session, vault, and open docs.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            *lock_unpoisoned(&harness.mock_cfg.error_response) = Some((
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "upstream unavailable".to_owned(),
            ));
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 500, .. }));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Authenticated
            );
            assert_eq!(harness.state.open_document_session_count(), 1);
            assert!(!harness.session_handle.is_purged());
            assert!(!harness.vault_handle.is_purged());
            assert!(!harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }

        // 2. 500 error when `now >= access_expires_at` must atomically lock and purge session, vault, and open docs.
        {
            let harness = build_refresh_harness(base, 120, 3600).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(180)).timestamp(),
                Ordering::SeqCst,
            );
            *lock_unpoisoned(&harness.mock_cfg.error_response) = Some((
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "upstream unavailable".to_owned(),
            ));
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 500, .. }));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }

        // 3. Transport failure when `now >= access_expires_at` must atomically lock and purge.
        {
            let harness = build_refresh_harness(base, 120, 3600).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(180)).timestamp(),
                Ordering::SeqCst,
            );
            harness.server_handle.abort();
            let _ = harness.server_handle.await;

            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::Transport(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
        }

        // 4. 401 failure when `now >= access_expires_at` must atomically lock and purge.
        {
            let harness = build_refresh_harness(base, 120, 3600).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(180)).timestamp(),
                Ordering::SeqCst,
            );
            *lock_unpoisoned(&harness.mock_cfg.error_response) = Some((
                StatusCode::UNAUTHORIZED,
                "INVALID_REFRESH_TOKEN".to_owned(),
                "refresh token invalid".to_owned(),
            ));
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 401, .. }));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }

        // 5. Unexpectedly empty refresh token in `prepare_refresh_token` when `now >= access_expires_at`
        //    must atomically lock and purge without issuing any HTTP request.
        {
            let harness = build_refresh_harness(base, 120, 3600).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(180)).timestamp(),
                Ordering::SeqCst,
            );
            harness.session_handle.with_lock(|session| {
                session.refresh_token.purge();
            });
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(harness.mock_cfg.request_count.load(Ordering::SeqCst), 0);
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }
    }

    #[tokio::test]
    async fn refresh_session_purges_on_authoritative_revocation_even_before_access_expiry() {
        use axum::http::StatusCode;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();

        // 1. 401 SESSION_REVOKED while `now < access_expires_at` -> fail closed & purge RAM immediately.
        {
            let harness = build_refresh_harness(base, 600, 3600).await;
            *lock_unpoisoned(&harness.mock_cfg.error_response) = Some((
                StatusCode::UNAUTHORIZED,
                "SESSION_REVOKED".to_owned(),
                "session has been revoked".to_owned(),
            ));
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(
                err,
                DesktopError::Server {
                    status: 401,
                    ref code,
                    ..
                } if code == "SESSION_REVOKED"
            ));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }

        // 2. 403 ACCOUNT_INACTIVE while `now < access_expires_at` -> fail closed & purge RAM immediately.
        {
            let harness = build_refresh_harness(base, 600, 3600).await;
            *lock_unpoisoned(&harness.mock_cfg.error_response) = Some((
                StatusCode::FORBIDDEN,
                "ACCOUNT_INACTIVE".to_owned(),
                "account disabled".to_owned(),
            ));
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(
                err,
                DesktopError::Server {
                    status: 403,
                    ref code,
                    ..
                } if code == "ACCOUNT_INACTIVE"
            ));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn commit_refreshed_session_rejects_empty_tokens_and_expired_timestamps_and_purges_if_access_expired()
     {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();

        // 1. Empty tokens while `now < access_expires_at` -> SecurityPolicyViolation, preserves live session.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            *lock_unpoisoned(&harness.mock_cfg.override_access_token) = Some(String::new());
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Authenticated
            );
            assert_eq!(harness.state.open_document_session_count(), 1);
            harness.session_handle.with_lock(|s| {
                assert_eq!(s.access_token.expose_secret(), "initial-access-token");
                assert_eq!(s.refresh_token.expose_secret(), "initial-refresh-token");
            });

            *lock_unpoisoned(&harness.mock_cfg.override_access_token) = None;
            *lock_unpoisoned(&harness.mock_cfg.override_refresh_token) = Some(String::new());
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Authenticated
            );
            harness.server_handle.abort();
        }

        // 2. Empty tokens when `now >= access_expires_at` -> SecurityPolicyViolation + atomic lock & purge.
        {
            let harness = build_refresh_harness(base, 120, 3600).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(180)).timestamp(),
                Ordering::SeqCst,
            );
            *lock_unpoisoned(&harness.mock_cfg.override_access_token) = Some(String::new());
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }

        // 3. Already-expired timestamps while `now < access_expires_at` -> SessionLocked, preserves live session.
        {
            let harness = build_refresh_harness(base, 300, 3600).await;
            *lock_unpoisoned(&harness.mock_cfg.override_access_ttl_secs) = Some(-5);
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Authenticated
            );
            assert_eq!(harness.state.open_document_session_count(), 1);
            harness.session_handle.with_lock(|s| {
                assert_eq!(s.access_token.expose_secret(), "initial-access-token");
                assert_eq!(s.refresh_token.expose_secret(), "initial-refresh-token");
            });
            harness.server_handle.abort();
        }

        // 4. Already-expired timestamps when `now >= access_expires_at` -> SessionLocked + atomic lock & purge.
        {
            let harness = build_refresh_harness(base, 120, 3600).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(180)).timestamp(),
                Ordering::SeqCst,
            );
            *lock_unpoisoned(&harness.mock_cfg.override_refresh_ttl_secs) = Some(0);
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }

        // 5. Mismatched session_id when `now >= access_expires_at` -> SecurityPolicyViolation + atomic lock & purge.
        {
            let harness = build_refresh_harness(base, 120, 3600).await;
            harness.clock_unix.store(
                (base + chrono::Duration::seconds(180)).timestamp(),
                Ordering::SeqCst,
            );
            *lock_unpoisoned(&harness.mock_cfg.override_session_id) = Some(Uuid::new_v4());
            let err = harness.state.refresh_session().await.unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
            assert_eq!(
                harness.state.session_state().status,
                SessionLifecycleStatus::Locked
            );
            assert_eq!(harness.state.open_document_session_count(), 0);
            assert!(harness.session_handle.is_purged());
            assert!(harness.vault_handle.is_purged());
            assert!(harness.pt_handle.is_purged());
            harness.server_handle.abort();
        }
    }

    // -----------------------------------------------------------------------
    // Story #174: Zero-Knowledge Document Sharing Unit Tests (Axum Mock + Gates)
    // -----------------------------------------------------------------------

    type PaginatedDevicePage = (Vec<serde_json::Value>, Option<u64>, Option<bool>);

    struct SharingMockConfig {
        ws_id: String,
        resource_id: String,
        caller_user_id: String,
        caller_device_id: String,
        clock_unix: Arc<std::sync::atomic::AtomicI64>,
        cap_seed: [u8; 32],
        caller_envelope_json: serde_json::Value,
        team_pool_mode: Mutex<bool>,
        roles_response:
            Mutex<Result<Vec<serde_json::Value>, (axum::http::StatusCode, String, String)>>,
        recipient_devices: Mutex<Vec<serde_json::Value>>,
        recipient_device_pages: Mutex<Option<Vec<PaginatedDevicePage>>>,
        recipient_keys_user_id_override: Mutex<Option<String>>,
        public_keys_error: Mutex<Option<(axum::http::StatusCode, String, String)>>,
        assign_error: Mutex<Option<(axum::http::StatusCode, String, String)>>,
        share_error: Mutex<Option<(axum::http::StatusCode, String, String)>>,
        assign_calls: Mutex<Vec<serde_json::Value>>,
        revoke_calls: Mutex<Vec<serde_json::Value>>,
        share_calls: Mutex<Vec<serde_json::Value>>,
        public_keys_pause_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
        share_pause_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    }

    fn test_b64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = if chunk.len() > 1 {
                u32::from(chunk[1])
            } else {
                0
            };
            let b2 = if chunk.len() > 2 {
                u32::from(chunk[2])
            } else {
                0
            };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push(if chunk.len() > 1 {
                char::from(TABLE[((n >> 6) & 0x3f) as usize])
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                char::from(TABLE[(n & 0x3f) as usize])
            } else {
                '='
            });
        }
        out
    }

    #[allow(clippy::too_many_lines)]
    async fn spawn_sharing_mock_server(
        cfg: Arc<SharingMockConfig>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use std::collections::HashMap;
        use std::net::Ipv4Addr;
        use std::sync::atomic::Ordering;

        use axum::response::IntoResponse as _;
        use ring::signature::{Ed25519KeyPair, KeyPair as _};

        let kp_init = Ed25519KeyPair::from_seed_unchecked(&cfg.cap_seed).unwrap();
        let pub_bytes = kp_init.public_key().as_ref().to_vec();
        let fp_hex = hex::encode(Sha256::digest(&pub_bytes));
        let server_key_id = format!("cap_ed25519_{}", &fp_hex[..16]);
        let pub_b64 = test_b64_encode(&pub_bytes);

        let cap_key_id_clone = server_key_id.clone();
        let cap_fp_clone = fp_hex.clone();
        let cap_pub_clone = pub_b64.clone();

        let cfg_roles_get = Arc::clone(&cfg);
        let cfg_roles_post = Arc::clone(&cfg);
        let cfg_roles_revoke = Arc::clone(&cfg);
        let cfg_exchange = Arc::clone(&cfg);
        let cfg_retrieve = Arc::clone(&cfg);
        let cfg_pubkeys = Arc::clone(&cfg);
        let cfg_share = Arc::clone(&cfg);
        let retrieve_key_id = server_key_id.clone();

        let app = axum::Router::new()
            .route(
                "/v1/keys/capability-public-key",
                axum::routing::get(move || {
                    let key_id = cap_key_id_clone.clone();
                    let fp = cap_fp_clone.clone();
                    let pk = cap_pub_clone.clone();
                    async move {
                        axum::Json(serde_json::json!({
                            "server_key_id": key_id,
                            "algorithm": "ed25519",
                            "public_key_b64": pk,
                            "fingerprint_sha256": fp,
                        }))
                    }
                }),
            )
            .route(
                "/v1/keys/exchange/session",
                axum::routing::post(move || {
                    let cfg = Arc::clone(&cfg_exchange);
                    async move {
                        let now = DateTime::<Utc>::from_timestamp(
                            cfg.clock_unix.load(Ordering::SeqCst),
                            0,
                        )
                        .unwrap();
                        (
                            axum::http::StatusCode::CREATED,
                            axum::Json(serde_json::json!({
                                "exchange_session_id": Uuid::new_v4(),
                                "retrieval_nonce": "nonce_share_test_0123456789abcdef",
                                "workspace_id": cfg.ws_id,
                                "resource_id": cfg.resource_id,
                                "device_id": cfg.caller_device_id,
                                "issued_at": now,
                                "expires_at": now + chrono::Duration::seconds(120),
                            })),
                        )
                    }
                }),
            )
            .route(
                "/v1/keys/envelopes/retrieve",
                axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let cfg = Arc::clone(&cfg_retrieve);
                    let key_id = retrieve_key_id.clone();
                    async move {
                        let now = DateTime::<Utc>::from_timestamp(
                            cfg.clock_unix.load(Ordering::SeqCst),
                            0,
                        )
                        .unwrap();
                        let nonce = body["retrieval_nonce"]
                            .as_str()
                            .unwrap_or("nonce_share_test_0123456789abcdef")
                            .to_owned();
                        let claims = veil_cli::CapabilityClaimsDto {
                            claim_id: Uuid::new_v4(),
                            user_id: cfg.caller_user_id.clone(),
                            device_id: cfg.caller_device_id.clone(),
                            workspace_id: cfg.ws_id.clone(),
                            resource_id: cfg.resource_id.clone(),
                            key_version: 1,
                            access_mode: CapabilityAccessMode::Editable,
                            watermark_required: false,
                            watermark_label: None,
                            issued_at: now,
                            expires_at: now + chrono::Duration::seconds(120),
                            server_key_id: key_id,
                            retrieval_nonce: Some(nonce),
                            current_blob_id: None,
                            current_blob_sha256_hex: None,
                            current_revision: None,
                        };
                        let signing_bytes = claims.canonical_signing_bytes().unwrap();
                        let kp = Ed25519KeyPair::from_seed_unchecked(&cfg.cap_seed).unwrap();
                        let sig = kp.sign(&signing_bytes);
                        let sig_b64 = test_b64_encode(sig.as_ref());
                        let is_team_pool = *lock_unpoisoned(&cfg.team_pool_mode);

                        let mut resp = serde_json::json!({
                            "workspace_id": cfg.ws_id,
                            "resource_id": cfg.resource_id,
                            "current_blob_id": "blob_doc_01",
                            "current_key_version": 1,
                            "user_id": cfg.caller_user_id,
                            "device_id": cfg.caller_device_id,
                            "totp_verified": true,
                            "totp_verified_at": now,
                            "envelopes": if is_team_pool {
                                serde_json::json!([])
                            } else {
                                serde_json::json!([cfg.caller_envelope_json.clone()])
                            },
                            "capability_claim": {
                                "claims": claims,
                                "signature_algorithm": "ed25519",
                                "signature_b64": sig_b64,
                            }
                        });
                        if is_team_pool {
                            resp["workspace_wrapped_dek"] = serde_json::json!({
                                "wrapped_dek_id": Uuid::new_v4(),
                                "workspace_id": cfg.ws_id,
                                "resource_id": cfg.resource_id,
                                "key_version": 1,
                                "wk_version": 1,
                                "wrap_algorithm": "aes-256-gcm",
                                "payload_cipher_suite": "aes-256-gcm",
                                "nonce_b64": "AAAAAAAAAAAAAAAA",
                                "wrapped_dek_ciphertext_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                "integrity_tag_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
                                "aad_context_b64": "dGVhbV9wb29s",
                                "status": "active",
                                "created_at": now,
                            });
                        }
                        axum::Json(resp)
                    }
                }),
            )
            .route(
                "/v1/policies/{workspace_id}/roles",
                axum::routing::get(move || {
                    let cfg = Arc::clone(&cfg_roles_get);
                    async move {
                        match lock_unpoisoned(&cfg.roles_response).clone() {
                            Ok(roles) => axum::Json(serde_json::json!({
                                "workspace_id": cfg.ws_id,
                                "roles": roles,
                            }))
                            .into_response(),
                            Err((status, code, message)) => (
                                status,
                                axum::Json(serde_json::json!({
                                    "error": { "code": code, "message": message }
                                })),
                            )
                                .into_response(),
                        }
                    }
                })
                .post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let cfg = Arc::clone(&cfg_roles_post);
                    async move {
                        lock_unpoisoned(&cfg.assign_calls).push(body);
                        if let Some((status, code, message)) =
                            lock_unpoisoned(&cfg.assign_error).clone()
                        {
                            return (
                                status,
                                axum::Json(serde_json::json!({
                                    "error": { "code": code, "message": message }
                                })),
                            )
                                .into_response();
                        }
                        (
                            axum::http::StatusCode::CREATED,
                            axum::Json(serde_json::json!({})),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v1/policies/{workspace_id}/roles/revoke",
                axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let cfg = Arc::clone(&cfg_roles_revoke);
                    async move {
                        let user_id = body["user_id"].as_str().unwrap_or("").to_owned();
                        let resource_id = body["resource_id"].as_str().map(str::to_owned);
                        lock_unpoisoned(&cfg.revoke_calls).push(body);
                        axum::Json(serde_json::json!({
                            "workspace_id": cfg.ws_id,
                            "resource_id": resource_id,
                            "user_id": user_id,
                            "revoked": true,
                            "revoked_envelopes": 1,
                        }))
                    }
                }),
            )
            .route(
                "/v1/users/{user_id}/devices/public-keys",
                axum::routing::get(
                    move |axum::extract::Path(user_id): axum::extract::Path<String>,
                          axum::extract::Query(params): axum::extract::Query<
                        HashMap<String, String>,
                    >| {
                        let cfg = Arc::clone(&cfg_pubkeys);
                        async move {
                            let gate = lock_unpoisoned(&cfg.public_keys_pause_gate).take();
                            if let Some((entered, release)) = gate {
                                entered.notify_one();
                                release.notified().await;
                            }
                            if let Some((status, code, message)) =
                                lock_unpoisoned(&cfg.public_keys_error).clone()
                            {
                                return (
                                    status,
                                    axum::Json(serde_json::json!({
                                        "error": { "code": code, "message": message }
                                    })),
                                )
                                    .into_response();
                            }
                            let resp_user_id = lock_unpoisoned(&cfg.recipient_keys_user_id_override)
                                .clone()
                                .unwrap_or(user_id);
                            if let Some(pages) =
                                lock_unpoisoned(&cfg.recipient_device_pages).clone()
                            {
                                let offset = params
                                    .get("offset")
                                    .and_then(|v| v.parse::<usize>().ok())
                                    .unwrap_or(0);
                                let idx = offset.min(pages.len().saturating_sub(1));
                                let (devices, next_offset, truncated) = pages
                                    .get(idx)
                                    .cloned()
                                    .unwrap_or_else(|| (Vec::new(), None, None));
                                let mut payload = serde_json::json!({
                                    "user_id": resp_user_id,
                                    "devices": devices,
                                });
                                if let Some(next) = next_offset {
                                    payload["next_offset"] = serde_json::json!(next);
                                }
                                if let Some(trunc) = truncated {
                                    payload["truncated"] = serde_json::json!(trunc);
                                }
                                return axum::Json(payload).into_response();
                            }
                            let devices = lock_unpoisoned(&cfg.recipient_devices).clone();
                            axum::Json(serde_json::json!({
                                "user_id": resp_user_id,
                                "devices": devices,
                            }))
                            .into_response()
                        }
                    },
                ),
            )
            .route(
                "/v1/workspaces/{workspace_id}/resources/{resource_id}/share",
                axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let cfg = Arc::clone(&cfg_share);
                    async move {
                        let gate = lock_unpoisoned(&cfg.share_pause_gate).take();
                        if let Some((entered, release)) = gate {
                            entered.notify_one();
                            release.notified().await;
                        }
                        lock_unpoisoned(&cfg.share_calls).push(body.clone());
                        if let Some((status, code, message)) =
                            lock_unpoisoned(&cfg.share_error).clone()
                        {
                            return (
                                status,
                                axum::Json(serde_json::json!({
                                    "error": { "code": code, "message": message }
                                })),
                            )
                                .into_response();
                        }
                        let count = body["envelopes"]
                            .as_array()
                            .map_or(0, Vec::len) as u64;
                        (
                            axum::http::StatusCode::CREATED,
                            axum::Json(serde_json::json!({
                                "workspace_id": cfg.ws_id,
                                "resource_id": cfg.resource_id,
                                "key_version": 1,
                                "shared_envelopes": count,
                                "envelope_ids": [],
                            })),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v1/workspaces/{workspace_id}/authority",
                axum::routing::get(
                    |axum::extract::Path(ws_id): axum::extract::Path<String>| async move {
                        axum::Json(serde_json::json!({
                            "workspace_id": ws_id,
                            "latest_authority_seq": 0,
                            "statements": [],
                        }))
                    },
                ),
            )
            .route(
                "/v1/auth/logout",
                axum::routing::post(|| async {
                    axum::Json(serde_json::json!({ "revoked": true }))
                }),
            );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    struct SeededSharingHarness {
        _tmp: tempfile::TempDir,
        state: Arc<DesktopAppState>,
        clock_unix: Arc<std::sync::atomic::AtomicI64>,
        session_id: Uuid,
        session_handle: SharedSecretHandle<LocalSession>,
        vault_handle: SharedSecretHandle<UnlockedDeviceKeypair>,
        caller_pk_json: serde_json::Value,
        mock_cfg: Arc<SharingMockConfig>,
        server_handle: tokio::task::JoinHandle<()>,
    }

    #[allow(clippy::too_many_lines)]
    async fn build_sharing_harness(base_time: DateTime<Utc>) -> SeededSharingHarness {
        use std::sync::atomic::{AtomicI64, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let clock_unix = Arc::new(AtomicI64::new(base_time.timestamp()));
        let ws_id = "ws_share_unit".to_owned();
        let resource_id = "res_doc_unit".to_owned();
        let caller_user_id = "usr_alice".to_owned();
        let caller_device_id = "dev_alice_01".to_owned();

        // Generate and persist a real local AEAD-authenticated hybrid PQ keystore for Alice
        // so self-share local keystore pinning exercises real disk verification.
        let ks_registry = PurgeRegistry::new();
        let caller_passphrase = SecretText::new("AliceUnitPass!2026");
        let caller_user = UserId::new(&caller_user_id).unwrap();
        let caller_device = DeviceId::new(&caller_device_id).unwrap();
        let caller_ks = EncryptedDeviceKeystore::generate_and_seal(
            &caller_user,
            &caller_device,
            &caller_passphrase,
            KdfParams::new(1024, 1, 1).unwrap(),
            &ks_registry,
        )
        .unwrap();
        let local_store = SessionStore::new(cfg_dir.clone());
        caller_ks
            .save(&local_store.device_keystore_path(&caller_device))
            .unwrap();
        let caller_unlocked = caller_ks
            .unlock_with_policy(&caller_passphrase, &ks_registry, MemoryLockPolicy::Required)
            .unwrap();
        let caller_pk_dto = veil_cli::UserDevicePublicKeyDto {
            device_id: caller_device_id.clone(),
            user_id: caller_user_id.clone(),
            public_key_b64: caller_ks.public_key_b64.clone(),
            algorithm: caller_ks.algorithm.clone(),
            public_key_mlkem768_b64: caller_ks.public_key_mlkem768_b64.clone(),
            public_key_ed25519_b64: caller_ks.public_key_signing_b64.clone(),
            trust_posture: "trusted".to_owned(),
            hardware_isolation_posture: "software_only".to_owned(),
            status: "active".to_owned(),
            enrolled_at: base_time,
        };
        let caller_pk_json = serde_json::to_value(&caller_pk_dto).unwrap();
        let caller_pk = RecipientDevicePublicKey::from_user_device_dto(&caller_pk_dto).unwrap();
        let dek = veil_crypto::SecretBuffer::new([0x5a; 32]).unwrap();
        let wrapped_caller = wrap_file_dek_for_server(
            &dek,
            &ws_id,
            &resource_id,
            &caller_user_id,
            &caller_device_id,
            CipherSuite::Aes256Gcm,
            1,
            &caller_pk,
            true,
        )
        .unwrap();
        let caller_envelope_json = serde_json::json!({
            "envelope_id": Uuid::new_v4(),
            "workspace_id": ws_id,
            "resource_id": resource_id,
            "recipient_user_id": caller_user_id,
            "recipient_device_id": caller_device_id,
            "key_version": wrapped_caller.key_version,
            "wrap_algorithm": wrapped_caller.wrap_algorithm,
            "payload_cipher_suite": wrapped_caller.payload_cipher_suite,
            "ephemeral_public_key_b64": wrapped_caller.ephemeral_public_key_b64,
            "kem_ciphertext_b64": wrapped_caller.kem_ciphertext_b64,
            "nonce_b64": wrapped_caller.nonce_b64,
            "wrapped_key_ciphertext_b64": wrapped_caller.wrapped_key_ciphertext_b64,
            "integrity_tag_b64": wrapped_caller.integrity_tag_b64,
            "aad_context_b64": wrapped_caller.aad_context_b64,
            "status": "active",
            "created_at": base_time,
        });

        // Generate valid default recipient device (hybrid PQ).
        let bob_kp =
            veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let default_recipient_device = serde_json::json!({
            "device_id": "dev_bob_pq",
            "user_id": "usr_bob",
            "public_key_b64": test_b64_encode(bob_kp.public_key().x25519.as_bytes()),
            "algorithm": "x25519-mlkem768",
            "public_key_mlkem768_b64": test_b64_encode(bob_kp.public_key().ml_kem_768.as_bytes()),
            "trust_posture": "trusted",
            "hardware_isolation_posture": "software_only",
            "status": "active",
            "enrolled_at": base_time,
        });

        let mock_cfg = Arc::new(SharingMockConfig {
            ws_id: ws_id.clone(),
            resource_id: resource_id.clone(),
            caller_user_id: caller_user_id.clone(),
            caller_device_id: caller_device_id.clone(),
            clock_unix: Arc::clone(&clock_unix),
            cap_seed: [0x42; 32],
            caller_envelope_json,
            team_pool_mode: Mutex::new(false),
            roles_response: Mutex::new(Ok(vec![serde_json::json!({
                "workspace_id": ws_id,
                "user_id": caller_user_id,
                "role": "owner",
                "granted_by": caller_user_id,
                "granted_at": base_time,
            })])),
            recipient_devices: Mutex::new(vec![default_recipient_device]),
            recipient_device_pages: Mutex::new(None),
            recipient_keys_user_id_override: Mutex::new(None),
            public_keys_error: Mutex::new(None),
            assign_error: Mutex::new(None),
            share_error: Mutex::new(None),
            assign_calls: Mutex::new(Vec::new()),
            revoke_calls: Mutex::new(Vec::new()),
            share_calls: Mutex::new(Vec::new()),
            public_keys_pause_gate: Mutex::new(None),
            share_pause_gate: Mutex::new(None),
        });
        let (server_url, server_handle) = spawn_sharing_mock_server(Arc::clone(&mock_cfg)).await;

        let clock_ref = Arc::clone(&clock_unix);
        let clock: CliClock = Arc::new(move || {
            DateTime::<Utc>::from_timestamp(clock_ref.load(Ordering::SeqCst), 0).unwrap()
        });
        let cfg = DesktopRuntimeConfig {
            server_url: server_url.clone(),
            nextcloud_url: "http://127.0.0.1:18088".to_owned(),
            config_dir: cfg_dir,
            sync_root: Some(tmp.path().join("sync")),
            storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
            sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
            keystore_memory_lock_policy: MemoryLockPolicy::Required,
            pinned_capability_key_fingerprint: None,
            kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
            require_blob_commitments: false,
        };
        let state = Arc::new(DesktopAppState::with_clock(cfg, clock).unwrap());

        let session_id = Uuid::new_v4();
        let access_expires_at = base_time + chrono::Duration::seconds(3600);
        let refresh_expires_at = base_time + chrono::Duration::seconds(7200);
        let step_up_expires_at = base_time + chrono::Duration::seconds(300);
        let local_session = LocalSession {
            version: SESSION_SCHEMA_VERSION,
            server_url,
            user_id: caller_user_id.clone(),
            username: "alice@veil.test".to_owned(),
            session_id,
            role: "user".to_owned(),
            totp_enrolled: true,
            access_token: SecretText::new("share-access-token"),
            refresh_token: SecretText::new("share-refresh-token"),
            access_expires_at,
            refresh_expires_at,
            step_up_token: Some(SecretText::new("share-step-up-token")),
            step_up_verified_at: Some(base_time),
            step_up_expires_at: Some(step_up_expires_at),
            active_device_id: Some(caller_device_id.clone()),
        };
        let session_handle = state.session_registry.register_secret(local_session);
        let vault_handle = state.session_registry.register_secret(caller_unlocked);

        {
            let mut slot = lock_unpoisoned(&state.session);
            *slot = SessionSlot::Authenticated {
                handle: session_handle.clone(),
                user_id: caller_user_id,
                username: "alice@veil.test".to_owned(),
                session_id,
                role: "user".to_owned(),
                totp_enrolled: true,
                totp_verified: true,
                access_expires_at,
                refresh_expires_at,
                refresh_epoch: 0,
                step_up_expires_at: Some(step_up_expires_at),
                active_device_id: Some(caller_device_id.clone()),
                unlocked_vault: Some((caller_device, vault_handle.clone())),
            };
        }

        SeededSharingHarness {
            _tmp: tmp,
            state,
            clock_unix,
            session_id,
            session_handle,
            vault_handle,
            caller_pk_json,
            mock_cfg,
            server_handle,
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn share_document_rolls_back_newly_assigned_role_when_post_share_fails() {
        let base = DateTime::<Utc>::from_timestamp(1_796_850_000, 0).unwrap();

        // Case A: New recipient with no prior role, POST /share returns 500 -> assign + rollback revoke.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.share_error) = Some((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "transient vault write failure".to_owned(),
            ));

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 500, .. }));

            let assigns = lock_unpoisoned(&h.mock_cfg.assign_calls);
            assert_eq!(assigns.len(), 1);
            assert_eq!(assigns[0]["user_id"], "usr_bob");
            assert_eq!(assigns[0]["resource_id"], h.mock_cfg.resource_id);

            let revokes = lock_unpoisoned(&h.mock_cfg.revoke_calls);
            assert_eq!(
                revokes.len(),
                1,
                "newly created resource role must be rolled back on POST /share failure"
            );
            assert_eq!(revokes[0]["user_id"], "usr_bob");
            assert_eq!(revokes[0]["resource_id"], h.mock_cfg.resource_id);
            h.server_handle.abort();
        }

        // Case B: Pre-existing direct grant (`viewer` -> `editor` upgrade), POST /share fails ->
        // prior role is NOT mutated and NOT rolled back!
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.roles_response) = Ok(vec![
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_alice",
                    "role": "owner",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "resource_id": h.mock_cfg.resource_id,
                    "user_id": "usr_bob",
                    "role": "viewer",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
            ]);
            *lock_unpoisoned(&h.mock_cfg.share_error) = Some((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "share failed during upgrade".to_owned(),
            ));

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "editor".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 500, .. }));
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.assign_calls).len(),
                0,
                "pre-existing direct role must not be mutated before POST /share succeeds"
            );
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.revoke_calls).len(),
                0,
                "pre-existing direct role must NEVER be revoked on upgrade failure"
            );
            h.server_handle.abort();
        }

        // Case C: 409 ENVELOPE_REVOKED_AT_VERSION fails closed AND rolls back newly created role.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.share_error) = Some((
                axum::http::StatusCode::CONFLICT,
                "ENVELOPE_REVOKED_AT_VERSION".to_owned(),
                "envelope revoked at this key version".to_owned(),
            ));

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                DesktopError::Server {
                    status: 409,
                    ref code,
                    ..
                } if code == "ENVELOPE_REVOKED_AT_VERSION"
            ));
            assert_eq!(lock_unpoisoned(&h.mock_cfg.revoke_calls).len(), 1);
            h.server_handle.abort();
        }

        // Case D: Existing workspace member (`has_any_workspace_role == true`,
        // `prior_resource_role == None`) when POST /share returns 500 -> ZERO POST /roles calls
        // and ZERO POST /roles/revoke calls (never cascade-revokes pre-existing envelopes!).
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.roles_response) = Ok(vec![
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_alice",
                    "role": "owner",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_bob",
                    "role": "viewer",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
            ]);
            *lock_unpoisoned(&h.mock_cfg.share_error) = Some((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "transient share failure for workspace member".to_owned(),
            ));

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "editor".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 500, .. }));
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.assign_calls).len(),
                0,
                "existing workspace member must not be assigned a direct role before POST /share succeeds"
            );
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.revoke_calls).len(),
                0,
                "existing workspace member must NEVER have revoke_workspace_role invoked on POST /share failure"
            );
            h.server_handle.abort();
        }

        // Case E: Workspace owner self-sharing (`usr_alice`) when POST /share returns 500 ->
        // ZERO POST /roles calls and ZERO POST /roles/revoke calls.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.recipient_devices) = vec![h.caller_pk_json.clone()];
            *lock_unpoisoned(&h.mock_cfg.share_error) = Some((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "transient share failure on self-share".to_owned(),
            ));

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_alice".to_owned(),
                    role: "editor".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 500, .. }));
            assert_eq!(lock_unpoisoned(&h.mock_cfg.assign_calls).len(), 0);
            assert_eq!(lock_unpoisoned(&h.mock_cfg.revoke_calls).len(), 0);
            h.server_handle.abort();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn share_document_rejects_zero_active_devices_and_corrupted_public_keys_with_rollback() {
        let base = DateTime::<Utc>::from_timestamp(1_796_851_000, 0).unwrap();

        let bad_device_cases: Vec<(&str, Option<String>, Vec<serde_json::Value>)> = vec![
            ("empty devices list", None, vec![]),
            (
                "only revoked device",
                None,
                vec![serde_json::json!({
                    "device_id": "dev_bob_revoked",
                    "user_id": "usr_bob",
                    "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "algorithm": "x25519",
                    "trust_posture": "trusted",
                    "hardware_isolation_posture": "software_only",
                    "status": "revoked",
                    "enrolled_at": base,
                })],
            ),
            (
                "malformed base64 x25519 public key",
                None,
                vec![serde_json::json!({
                    "device_id": "dev_bob_bad_b64",
                    "user_id": "usr_bob",
                    "public_key_b64": "!!!not-base64!!!",
                    "algorithm": "x25519",
                    "trust_posture": "trusted",
                    "hardware_isolation_posture": "software_only",
                    "status": "active",
                    "enrolled_at": base,
                })],
            ),
            (
                "hybrid algorithm missing mlkem768 key",
                None,
                vec![serde_json::json!({
                    "device_id": "dev_bob_missing_pq",
                    "user_id": "usr_bob",
                    "public_key_b64": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "algorithm": "x25519-mlkem768",
                    "trust_posture": "trusted",
                    "hardware_isolation_posture": "software_only",
                    "status": "active",
                    "enrolled_at": base,
                })],
            ),
            (
                "truncated mlkem768 public key",
                None,
                vec![serde_json::json!({
                    "device_id": "dev_bob_trunc_pq",
                    "user_id": "usr_bob",
                    "public_key_b64": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "algorithm": "x25519-mlkem768",
                    "public_key_mlkem768_b64": "AAAA",
                    "trust_posture": "trusted",
                    "hardware_isolation_posture": "software_only",
                    "status": "active",
                    "enrolled_at": base,
                })],
            ),
            (
                "mismatched top-level response user_id",
                Some("usr_eve".to_owned()),
                vec![serde_json::json!({
                    "device_id": "dev_bob_ok",
                    "user_id": "usr_bob",
                    "public_key_b64": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "algorithm": "x25519",
                    "trust_posture": "trusted",
                    "hardware_isolation_posture": "software_only",
                    "status": "active",
                    "enrolled_at": base,
                })],
            ),
            (
                "mismatched device user_id (cross-user key substitution)",
                None,
                vec![serde_json::json!({
                    "device_id": "dev_eve_injected",
                    "user_id": "usr_eve",
                    "public_key_b64": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "algorithm": "x25519",
                    "trust_posture": "trusted",
                    "hardware_isolation_posture": "software_only",
                    "status": "active",
                    "enrolled_at": base,
                })],
            ),
            (
                "colon-injected invalid device_id",
                None,
                vec![serde_json::json!({
                    "device_id": "dev_bob:1:aes-256-gcm",
                    "user_id": "usr_bob",
                    "public_key_b64": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "algorithm": "x25519",
                    "trust_posture": "trusted",
                    "hardware_isolation_posture": "software_only",
                    "status": "active",
                    "enrolled_at": base,
                })],
            ),
            (
                "duplicate active device_id with conflicting entry",
                None,
                vec![
                    serde_json::json!({
                        "device_id": "dev_bob_dup",
                        "user_id": "usr_bob",
                        "public_key_b64": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        "algorithm": "x25519",
                        "trust_posture": "trusted",
                        "hardware_isolation_posture": "software_only",
                        "status": "active",
                        "enrolled_at": base,
                    }),
                    serde_json::json!({
                        "device_id": "dev_bob_dup",
                        "user_id": "usr_bob",
                        "public_key_b64": "!!!corrupt-second-entry!!!",
                        "algorithm": "x25519",
                        "trust_posture": "trusted",
                        "hardware_isolation_posture": "software_only",
                        "status": "active",
                        "enrolled_at": base,
                    }),
                ],
            ),
        ];

        for (label, user_id_override, devices) in bad_device_cases {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.recipient_keys_user_id_override) = user_id_override;
            *lock_unpoisoned(&h.mock_cfg.recipient_devices) = devices;

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();

            assert!(
                matches!(
                    err,
                    DesktopError::InvalidInput(_)
                        | DesktopError::Serialization(_)
                        | DesktopError::Crypto(_)
                        | DesktopError::Core(_)
                        | DesktopError::SecurityPolicyViolation(_)
                ),
                "case `{label}` expected fail-closed validation/security/crypto error, got {err:?}"
            );
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.share_calls).len(),
                0,
                "case `{label}` must never call POST /share"
            );
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.revoke_calls).len(),
                1,
                "case `{label}` must roll back newly assigned resource role"
            );
            h.server_handle.abort();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn share_document_enforces_session_continuity_on_mid_flight_lock_logout_and_session_switch()
     {
        let base = DateTime::<Utc>::from_timestamp(1_796_852_000, 0).unwrap();

        // 1. Mid-flight `lock_session()` during GET /devices/public-keys aborts before POST /share
        //    and purges session + vault handles.
        {
            let h = build_sharing_harness(base).await;
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            *lock_unpoisoned(&h.mock_cfg.public_keys_pause_gate) =
                Some((Arc::clone(&entered), Arc::clone(&release)));

            let state_task = Arc::clone(&h.state);
            let req = ShareDocumentWithUserRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                device_id: None,
            };
            let task = tokio::spawn(async move { state_task.share_document_with_user(req).await });

            entered.notified().await;
            let _ = h.state.lock_session();
            release.notify_one();

            let err = task.await.unwrap().unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.share_calls).len(),
                0,
                "locked session must abort before POST /share"
            );
            assert!(h.session_handle.is_purged());
            assert!(h.vault_handle.is_purged());
            h.server_handle.abort();
        }

        // 2. Mid-flight `logout()` during GET /devices/public-keys aborts with NotAuthenticated.
        {
            let h = build_sharing_harness(base).await;
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            *lock_unpoisoned(&h.mock_cfg.public_keys_pause_gate) =
                Some((Arc::clone(&entered), Arc::clone(&release)));

            let state_task = Arc::clone(&h.state);
            let req = ShareDocumentWithUserRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                device_id: None,
            };
            let task = tokio::spawn(async move { state_task.share_document_with_user(req).await });

            entered.notified().await;
            let _ = h.state.logout().await.unwrap();
            release.notify_one();

            let err = task.await.unwrap().unwrap_err();
            assert!(matches!(err, DesktopError::NotAuthenticated(_)));
            assert_eq!(lock_unpoisoned(&h.mock_cfg.share_calls).len(), 0);
            assert!(h.session_handle.is_purged());
            assert!(h.vault_handle.is_purged());
            h.server_handle.abort();
        }

        // 3. Mid-flight session swap to a different `session_id` during POST /share aborts with SessionLocked.
        {
            let h = build_sharing_harness(base).await;
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            *lock_unpoisoned(&h.mock_cfg.share_pause_gate) =
                Some((Arc::clone(&entered), Arc::clone(&release)));

            let state_task = Arc::clone(&h.state);
            let req = ShareDocumentWithUserRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                device_id: None,
            };
            let task = tokio::spawn(async move { state_task.share_document_with_user(req).await });

            entered.notified().await;
            {
                let mut slot = lock_unpoisoned(&h.state.session);
                if let SessionSlot::Authenticated {
                    ref mut session_id, ..
                } = *slot
                {
                    let replacement = Uuid::new_v4();
                    assert_ne!(replacement, h.session_id);
                    *session_id = replacement;
                }
            }
            release.notify_one();

            let err = task.await.unwrap().unwrap_err();
            assert!(matches!(err, DesktopError::SessionLocked(_)));
            h.server_handle.abort();
        }

        // 4. Mid-flight `lock_session()` during a FAILING GET /devices/public-keys (500) still
        //    reports `SessionLocked` because post-`.await` continuity runs BEFORE `res?`.
        {
            let h = build_sharing_harness(base).await;
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            *lock_unpoisoned(&h.mock_cfg.public_keys_pause_gate) =
                Some((Arc::clone(&entered), Arc::clone(&release)));
            *lock_unpoisoned(&h.mock_cfg.public_keys_error) = Some((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "transient directory error".to_owned(),
            ));

            let state_task = Arc::clone(&h.state);
            let req = ShareDocumentWithUserRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                device_id: None,
            };
            let task = tokio::spawn(async move { state_task.share_document_with_user(req).await });

            entered.notified().await;
            let _ = h.state.lock_session();
            release.notify_one();

            let err = task.await.unwrap().unwrap_err();
            assert!(
                matches!(err, DesktopError::SessionLocked(_)),
                "post-await continuity must report SessionLocked before propagating HTTP error, got {err:?}"
            );
            h.server_handle.abort();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sharing_commands_require_fresh_step_up_vault_and_valid_role() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(1_796_853_000, 0).unwrap();
        let h = build_sharing_harness(base).await;

        // 1. Invalid roles rejected fail-closed before touching network/vault.
        for bad_role in ["owner", "admin", "", "superadmin"] {
            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: bad_role.to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(
                matches!(err, DesktopError::InvalidInput(_)),
                "expected InvalidInput for role `{bad_role}`, got {err:?}"
            );
        }

        // 2. Manifest resource ID rejected across all 3 commands.
        let manifest_err = h
            .state
            .list_document_access(ListDocumentAccessRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            })
            .await
            .unwrap_err();
        assert!(matches!(manifest_err, DesktopError::InvalidInput(_)));

        // 3. Team-pool `workspace_wrapped_dek` resource fails closed with Conflict BEFORE mutating roles.
        *lock_unpoisoned(&h.mock_cfg.team_pool_mode) = true;
        let tp_err = h
            .state
            .share_document_with_user(ShareDocumentWithUserRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                device_id: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(tp_err, DesktopError::Conflict(_)));
        assert_eq!(lock_unpoisoned(&h.mock_cfg.assign_calls).len(), 0);
        *lock_unpoisoned(&h.mock_cfg.team_pool_mode) = false;

        // 4. 403 from GET /roles preserves HTTP status 403.
        *lock_unpoisoned(&h.mock_cfg.roles_response) = Err((
            axum::http::StatusCode::FORBIDDEN,
            "ADMIN_REQUIRED".to_owned(),
            "workspace owner or admin role required".to_owned(),
        ));
        let forbidden_err = h
            .state
            .list_document_access(ListDocumentAccessRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
            })
            .await
            .unwrap_err();
        assert_eq!(forbidden_err.to_ipc_dto().status, Some(403));
        assert_eq!(forbidden_err.ipc_code(), "ADMIN_REQUIRED");

        // 5. Locked vault returns DesktopError::VaultLocked (`vault_locked`) on share.
        {
            let mut slot = lock_unpoisoned(&h.state.session);
            if let SessionSlot::Authenticated {
                ref mut unlocked_vault,
                ..
            } = *slot
            {
                *unlocked_vault = None;
            }
        }
        let vault_err = h
            .state
            .share_document_with_user(ShareDocumentWithUserRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                device_id: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(vault_err, DesktopError::VaultLocked(_)));
        assert_eq!(vault_err.ipc_code(), "vault_locked");

        // 6. Expired TOTP step-up window returns DesktopError::TotpRequired (`totp_required`)
        //    on list, share, and revoke.
        h.clock_unix.store(
            (base + chrono::Duration::seconds(301)).timestamp(),
            Ordering::SeqCst,
        );
        let list_totp_err = h
            .state
            .list_document_access(ListDocumentAccessRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
            })
            .await
            .unwrap_err();
        assert!(matches!(list_totp_err, DesktopError::TotpRequired(_)));
        assert_eq!(list_totp_err.ipc_code(), "totp_required");

        let revoke_totp_err = h
            .state
            .revoke_document_access(RevokeDocumentAccessRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
            })
            .await
            .unwrap_err();
        assert!(matches!(revoke_totp_err, DesktopError::TotpRequired(_)));
        assert_eq!(revoke_totp_err.ipc_code(), "totp_required");

        h.server_handle.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn share_document_daybreak_rbac_skips_step4e_for_workspace_owner_and_higher_ws_roles() {
        let base = DateTime::<Utc>::from_timestamp(1_796_854_000, 0).unwrap();

        // 1. Non-owner WorkspaceAdmin (Alice) sharing with WorkspaceOwner (Bob) skips Step 4e
        //    so no `403 INSUFFICIENT_ROLE_PRIVILEGE` partial-failure leak occurs.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.roles_response) = Ok(vec![
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_alice",
                    "role": "admin",
                    "granted_by": "usr_bob",
                    "granted_at": base,
                }),
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_bob",
                    "role": "owner",
                    "granted_by": "usr_bob",
                    "granted_at": base,
                }),
            ]);
            // Even if POST /roles would return 403 INSUFFICIENT_ROLE_PRIVILEGE, Step 4e must be skipped.
            *lock_unpoisoned(&h.mock_cfg.assign_error) = Some((
                axum::http::StatusCode::FORBIDDEN,
                "INSUFFICIENT_ROLE_PRIVILEGE".to_owned(),
                "only workspace owners or global administrators may modify a workspace owner's role".to_owned(),
            ));

            let res = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "editor".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap();
            assert_eq!(res.shared_envelopes, 1);
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.assign_calls).len(),
                0,
                "must never write a resource role against a WorkspaceOwner"
            );
            assert_eq!(lock_unpoisoned(&h.mock_cfg.share_calls).len(), 1);
            h.server_handle.abort();
        }

        // 2. Workspace-level `editor` shared as `viewer` skips redundant Step 4e write because
        //    effective role uses `.max()` and workspace-level role >= requested role.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.roles_response) = Ok(vec![
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_alice",
                    "role": "owner",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_bob",
                    "role": "editor",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
            ]);

            let res = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap();
            assert_eq!(res.shared_envelopes, 1);
            assert_eq!(lock_unpoisoned(&h.mock_cfg.assign_calls).len(), 0);
            h.server_handle.abort();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn share_document_cross_doc_user_takes_step4a_and_ws_member_step4e_failure_reports_partial_state()
     {
        let base = DateTime::<Utc>::from_timestamp(1_796_855_000, 0).unwrap();

        // 1. Cross-document-only user (direct grant on `res_other`, NONE on `res_doc_unit` or workspace-wide)
        //    takes Step 4a + scoped rollback on `res_doc_unit` when POST /share fails.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.roles_response) = Ok(vec![
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_alice",
                    "role": "owner",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "resource_id": "res_other_doc",
                    "user_id": "usr_bob",
                    "role": "viewer",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
            ]);
            *lock_unpoisoned(&h.mock_cfg.share_error) = Some((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "injected share failure".to_owned(),
            ));

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::Server { status: 500, .. }));

            let assigns = lock_unpoisoned(&h.mock_cfg.assign_calls);
            assert_eq!(assigns.len(), 1, "cross-doc-only user must take Step 4a");
            assert_eq!(assigns[0]["resource_id"], h.mock_cfg.resource_id);

            let revokes = lock_unpoisoned(&h.mock_cfg.revoke_calls);
            assert_eq!(
                revokes.len(),
                1,
                "cross-doc-only user must roll back newly granted role on target resource"
            );
            assert_eq!(revokes[0]["resource_id"], h.mock_cfg.resource_id);
            h.server_handle.abort();
        }

        // 2. Existing workspace `viewer` upgraded to direct `editor`: Step 4d succeeds, Step 4e fails ->
        //    surfaces `SharePartialFailure` (`share_partial_failure`) and NEVER calls revoke.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.roles_response) = Ok(vec![
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_alice",
                    "role": "owner",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
                serde_json::json!({
                    "workspace_id": h.mock_cfg.ws_id,
                    "user_id": "usr_bob",
                    "role": "viewer",
                    "granted_by": "usr_alice",
                    "granted_at": base,
                }),
            ]);
            *lock_unpoisoned(&h.mock_cfg.assign_error) = Some((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR".to_owned(),
                "transient role store failure".to_owned(),
            ));

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "editor".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(
                matches!(err, DesktopError::SharePartialFailure(_)),
                "expected SharePartialFailure, got {err:?}"
            );
            assert_eq!(err.ipc_code(), "share_partial_failure");
            assert_eq!(lock_unpoisoned(&h.mock_cfg.share_calls).len(), 1);
            assert_eq!(lock_unpoisoned(&h.mock_cfg.assign_calls).len(), 1);
            assert_eq!(
                lock_unpoisoned(&h.mock_cfg.revoke_calls).len(),
                0,
                "partial Step 4e failure for workspace member must never cascade-revoke envelopes"
            );
            h.server_handle.abort();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn share_document_paginates_recipient_devices_and_fails_closed_on_truncation() {
        let base = DateTime::<Utc>::from_timestamp(1_796_856_000, 0).unwrap();

        let make_dev = |dev_id: &str| {
            let kp =
                veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
            serde_json::json!({
                "device_id": dev_id,
                "user_id": "usr_bob",
                "public_key_b64": test_b64_encode(kp.public_key().x25519.as_bytes()),
                "algorithm": "x25519-mlkem768",
                "public_key_mlkem768_b64": test_b64_encode(kp.public_key().ml_kem_768.as_bytes()),
                "trust_posture": "trusted",
                "hardware_isolation_posture": "software_only",
                "status": "active",
                "enrolled_at": base,
            })
        };

        // 1. Multi-page pagination (2 pages -> 2 devices wrapped).
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.recipient_device_pages) = Some(vec![
                (vec![make_dev("dev_bob_p1")], Some(1), Some(true)),
                (vec![make_dev("dev_bob_p2")], None, None),
            ]);

            let res = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap();
            assert_eq!(res.shared_envelopes, 2);
            assert_eq!(res.pq_protected_devices, 2);
            h.server_handle.abort();
        }

        // 2. Truncated page with missing `next_offset` fails closed with SecurityPolicyViolation + rollback.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.recipient_device_pages) =
                Some(vec![(vec![make_dev("dev_bob_trunc")], None, Some(true))]);

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
            assert_eq!(lock_unpoisoned(&h.mock_cfg.share_calls).len(), 0);
            assert_eq!(lock_unpoisoned(&h.mock_cfg.revoke_calls).len(), 1);
            h.server_handle.abort();
        }

        // 3. Non-advancing `next_offset` (`0`) fails closed with SecurityPolicyViolation + rollback.
        {
            let h = build_sharing_harness(base).await;
            *lock_unpoisoned(&h.mock_cfg.recipient_device_pages) =
                Some(vec![(vec![make_dev("dev_bob_loop")], Some(0), Some(true))]);

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_bob".to_owned(),
                    role: "viewer".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
            assert_eq!(lock_unpoisoned(&h.mock_cfg.share_calls).len(), 0);
            assert_eq!(lock_unpoisoned(&h.mock_cfg.revoke_calls).len(), 1);
            h.server_handle.abort();
        }
    }

    #[tokio::test]
    async fn share_document_self_share_pins_local_keystore_against_tampering_and_downgrade() {
        let base = DateTime::<Utc>::from_timestamp(1_796_857_000, 0).unwrap();

        // 1. Tampered X25519 key for caller's own locally enrolled device fails closed BEFORE POST /share.
        {
            let h = build_sharing_harness(base).await;
            let attacker_kp =
                veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
            let mut tampered = h.caller_pk_json.clone();
            tampered["public_key_b64"] =
                serde_json::json!(test_b64_encode(attacker_kp.public_key().x25519.as_bytes()));
            *lock_unpoisoned(&h.mock_cfg.recipient_devices) = vec![tampered];

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_alice".to_owned(),
                    role: "editor".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(
                matches!(err, DesktopError::SecurityPolicyViolation(_)),
                "expected SecurityPolicyViolation on tampered self key, got {err:?}"
            );
            assert_eq!(lock_unpoisoned(&h.mock_cfg.share_calls).len(), 0);
            h.server_handle.abort();
        }

        // 2. PQ downgrade (stripping ML-KEM-768 key and advertising classical `x25519`) fails closed.
        {
            let h = build_sharing_harness(base).await;
            let mut downgraded = h.caller_pk_json.clone();
            downgraded["algorithm"] = serde_json::json!("x25519");
            downgraded
                .as_object_mut()
                .unwrap()
                .remove("public_key_mlkem768_b64");
            *lock_unpoisoned(&h.mock_cfg.recipient_devices) = vec![downgraded];

            let err = h
                .state
                .share_document_with_user(ShareDocumentWithUserRequest {
                    workspace_id: h.mock_cfg.ws_id.clone(),
                    resource_id: h.mock_cfg.resource_id.clone(),
                    recipient_user_id: "usr_alice".to_owned(),
                    role: "editor".to_owned(),
                    device_id: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
            assert_eq!(lock_unpoisoned(&h.mock_cfg.share_calls).len(), 0);
            h.server_handle.abort();
        }
    }

    #[tokio::test]
    async fn share_document_requires_minimum_step_up_remaining_margin_before_role_mutation() {
        use std::sync::atomic::Ordering;

        let base = DateTime::<Utc>::from_timestamp(1_796_858_000, 0).unwrap();
        let h = build_sharing_harness(base).await;

        // Step-up expires at `base + 300s`. Advance clock to `base + 286s` (14s remaining <= 15s).
        h.clock_unix.store(
            (base + chrono::Duration::seconds(286)).timestamp(),
            Ordering::SeqCst,
        );

        let err = h
            .state
            .share_document_with_user(ShareDocumentWithUserRequest {
                workspace_id: h.mock_cfg.ws_id.clone(),
                resource_id: h.mock_cfg.resource_id.clone(),
                recipient_user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                device_id: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, DesktopError::TotpRequired(_)),
            "share with <= 15s step-up remaining must require fresh TOTP, got {err:?}"
        );
        assert_eq!(err.ipc_code(), "totp_required");
        assert_eq!(
            lock_unpoisoned(&h.mock_cfg.assign_calls).len(),
            0,
            "must not mutate roles when step-up margin is insufficient"
        );
        h.server_handle.abort();
    }

    #[test]
    fn desktop_runtime_config_parses_keystore_memory_lock_policy_strict_by_default() {
        let tmp = tempdir().unwrap();

        // 1. Default when unset is Required.
        let default_cfg =
            DesktopRuntimeConfig::from_env_lookup(|_| None, tmp.path().join("cfg")).unwrap();
        assert_eq!(
            default_cfg.keystore_memory_lock_policy,
            MemoryLockPolicy::Required
        );
        let default_state = DesktopAppState::new(default_cfg).unwrap();
        assert_eq!(
            default_state.keystore_memory_lock_policy(),
            MemoryLockPolicy::Required
        );
        assert_eq!(
            default_state.app_status().keystore_memory_lock_policy,
            "required"
        );

        // 2. Explicit strict aliases resolve to Required.
        for alias in ["required", "strict", "strict_fail_closed", "REQUIRED"] {
            let cfg = DesktopRuntimeConfig::from_env_lookup(
                |k| (k == ENV_KEYSTORE_MEMORY_LOCK_POLICY).then(|| alias.to_owned()),
                tmp.path().join("cfg"),
            )
            .unwrap();
            assert_eq!(cfg.keystore_memory_lock_policy, MemoryLockPolicy::Required);
        }

        // 3. Explicit best_effort aliases resolve to BestEffort and surface in AppStatusDto.
        for alias in ["best_effort", "best-effort", "BEST_EFFORT"] {
            let cfg = DesktopRuntimeConfig::from_env_lookup(
                |k| (k == ENV_KEYSTORE_MEMORY_LOCK_POLICY).then(|| alias.to_owned()),
                tmp.path().join("cfg"),
            )
            .unwrap();
            assert_eq!(
                cfg.keystore_memory_lock_policy,
                MemoryLockPolicy::BestEffort
            );
            let st = DesktopAppState::new(cfg).unwrap();
            assert_eq!(st.app_status().keystore_memory_lock_policy, "best_effort");
        }

        // 4. Forbidden or invalid values fail closed.
        for bad in ["no_lock", "nolock", "disabled", "invalid", "required\n"] {
            let err = DesktopRuntimeConfig::from_env_lookup(
                |k| (k == ENV_KEYSTORE_MEMORY_LOCK_POLICY).then(|| bad.to_owned()),
                tmp.path().join("cfg"),
            )
            .unwrap_err();
            assert!(matches!(err, DesktopError::Config(_)));
        }

        // 5. Direct programmatic MemoryLockPolicy::NoLock fails closed in DesktopAppState::new.
        let mut no_lock_cfg =
            DesktopRuntimeConfig::from_env_lookup(|_| None, tmp.path().join("cfg")).unwrap();
        no_lock_cfg.keystore_memory_lock_policy = MemoryLockPolicy::NoLock;
        assert!(matches!(
            DesktopAppState::new(no_lock_cfg),
            Err(DesktopError::Config(_))
        ));
    }

    #[tokio::test]
    async fn zeroizing_google_drive_token_provider_returns_zeroizing_string_and_redacts_debug() {
        let provider = ZeroizingGoogleDriveTokenProvider {
            token: BearerToken::new("ya29.desktop-gdrive-secret-token").unwrap(),
        };
        let debug_repr = format!("{provider:?}");
        assert!(!debug_repr.contains("desktop-gdrive-secret-token"));
        let token: Zeroizing<String> = provider.access_token().await.unwrap();
        assert_eq!(token.as_str(), "ya29.desktop-gdrive-secret-token");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn commit_login_session_slot_preserves_revocation_tokens_and_newer_commit_on_phase1_phase2_race()
     {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        type CommitTaskHandle = tokio::task::JoinHandle<Result<(), DesktopError>>;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&captured_requests);

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    lock_unpoisoned(&sink).push(req);
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let tmp = tempdir().unwrap();
        let mut cfg =
            DesktopRuntimeConfig::from_env_lookup(|_| None, tmp.path().join("cfg")).unwrap();
        cfg.server_url = format!("http://{addr}");
        let state = Arc::new(DesktopAppState::new(cfg).unwrap());
        let now = Utc::now();
        let server_url = format!("http://{addr}");

        let make_session = {
            let server_url = server_url.clone();
            move |sid: Uuid, access: &str, refresh: &str| LocalSession {
                version: SESSION_SCHEMA_VERSION,
                server_url: server_url.clone(),
                user_id: "usr_race_01".to_owned(),
                username: "race@veil.test".to_owned(),
                session_id: sid,
                role: "editor".to_owned(),
                access_token: SecretText::new(access.to_owned()),
                refresh_token: SecretText::new(refresh.to_owned()),
                access_expires_at: now + chrono::Duration::minutes(10),
                refresh_expires_at: now + chrono::Duration::hours(1),
                totp_enrolled: false,
                step_up_token: None,
                step_up_verified_at: None,
                step_up_expires_at: None,
                active_device_id: None,
            }
        };

        // Seed an active prior session S0 so Login A enters Phase 1's prior-session purge path.
        let gen0 = {
            let slot = lock_unpoisoned(&state.session);
            state.bump_login_generation_locked(&slot)
        };
        let sid0 = Uuid::new_v4();
        state
            .commit_login_session_slot(gen0, make_session(sid0, "tok_s0", "ref_s0"), |handle| {
                SessionSlot::Authenticated {
                    handle,
                    user_id: "usr_race_01".to_owned(),
                    username: "race@veil.test".to_owned(),
                    session_id: sid0,
                    role: "editor".to_owned(),
                    totp_enrolled: false,
                    totp_verified: false,
                    access_expires_at: now + chrono::Duration::minutes(10),
                    refresh_expires_at: now + chrono::Duration::hours(1),
                    refresh_epoch: 0,
                    step_up_expires_at: None,
                    active_device_id: None,
                    unlocked_vault: None,
                }
            })
            .await
            .unwrap();

        // Register a session_registry hook that fires during Login A's Phase-1 `on_file_close()`:
        // it bumps `login_generation` for Login B AND concurrently spawns Login B's commit on the
        // second worker thread while Login A still holds `login_commit_lock`. Because
        // `login_commit_lock` serializes commits, Login B waits until Login A's `on_file_close()`
        // finishes, then commits cleanly without being wiped; Login A aborts in Phase 2 and
        // revokes its stale remote session using its isolated `op_registry` backup token snapshot.
        let gen_a = {
            let slot = lock_unpoisoned(&state.session);
            state.bump_login_generation_locked(&slot)
        };
        let sid_b = Uuid::new_v4();
        let login_b_task_slot: Arc<Mutex<Option<CommitTaskHandle>>> = Arc::new(Mutex::new(None));
        let state_for_hook = Arc::clone(&state);
        let task_slot_for_hook = Arc::clone(&login_b_task_slot);
        let rt_handle = tokio::runtime::Handle::current();
        let server_url_for_hook = server_url.clone();
        let _hook = state.session_registry.register_hook(move |_reason| {
            let mut slot_guard = lock_unpoisoned(&task_slot_for_hook);
            if slot_guard.is_none() {
                let gen_b = {
                    let slot = lock_unpoisoned(&state_for_hook.session);
                    state_for_hook.bump_login_generation_locked(&slot)
                };
                let st_b = Arc::clone(&state_for_hook);
                let url_b = server_url_for_hook.clone();
                *slot_guard = Some(rt_handle.spawn(async move {
                    let sess_b = LocalSession {
                        version: SESSION_SCHEMA_VERSION,
                        server_url: url_b,
                        user_id: "usr_race_01".to_owned(),
                        username: "race@veil.test".to_owned(),
                        session_id: sid_b,
                        role: "editor".to_owned(),
                        access_token: SecretText::new("tok_live_b".to_owned()),
                        refresh_token: SecretText::new("ref_live_b".to_owned()),
                        access_expires_at: now + chrono::Duration::minutes(10),
                        refresh_expires_at: now + chrono::Duration::hours(1),
                        totp_enrolled: false,
                        step_up_token: None,
                        step_up_verified_at: None,
                        step_up_expires_at: None,
                        active_device_id: None,
                    };
                    st_b.commit_login_session_slot(gen_b, sess_b, |handle| {
                        SessionSlot::Authenticated {
                            handle,
                            user_id: "usr_race_01".to_owned(),
                            username: "race@veil.test".to_owned(),
                            session_id: sid_b,
                            role: "editor".to_owned(),
                            totp_enrolled: false,
                            totp_verified: false,
                            access_expires_at: now + chrono::Duration::minutes(10),
                            refresh_expires_at: now + chrono::Duration::hours(1),
                            refresh_epoch: 0,
                            step_up_expires_at: None,
                            active_device_id: None,
                            unlocked_vault: None,
                        }
                    })
                    .await
                }));
                drop(slot_guard);
                // Give Login B time to start contending on `login_commit_lock` while
                // Login A is still inside Phase-1 `on_file_close()`.
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });

        let sid_a = Uuid::new_v4();
        let res_a = state
            .commit_login_session_slot(
                gen_a,
                make_session(sid_a, "tok_stale_a_intact", "ref_stale_a_intact"),
                |handle| SessionSlot::Authenticated {
                    handle,
                    user_id: "usr_race_01".to_owned(),
                    username: "race@veil.test".to_owned(),
                    session_id: sid_a,
                    role: "editor".to_owned(),
                    totp_enrolled: false,
                    totp_verified: false,
                    access_expires_at: now + chrono::Duration::minutes(10),
                    refresh_expires_at: now + chrono::Duration::hours(1),
                    refresh_epoch: 0,
                    step_up_expires_at: None,
                    active_device_id: None,
                    unlocked_vault: None,
                },
            )
            .await;
        assert!(matches!(res_a, Err(DesktopError::SessionLocked(_))));

        let login_b_handle = lock_unpoisoned(&login_b_task_slot)
            .take()
            .expect("Phase-1 hook must have spawned Login B");
        login_b_handle.await.unwrap().unwrap();

        // Now simulate a second stale Login C (`gen_a < gen_b`) trying to commit AFTER Login B
        // committed: Login B's live handle MUST remain untouched and unpurged, while Login C's
        // remote session is revoked with its intact token!
        let sid_c = Uuid::new_v4();
        let res_c = state
            .commit_login_session_slot(
                gen_a,
                make_session(sid_c, "tok_stale_c_intact", "ref_stale_c_intact"),
                |handle| SessionSlot::Authenticated {
                    handle,
                    user_id: "usr_race_01".to_owned(),
                    username: "race@veil.test".to_owned(),
                    session_id: sid_c,
                    role: "editor".to_owned(),
                    totp_enrolled: false,
                    totp_verified: false,
                    access_expires_at: now + chrono::Duration::minutes(10),
                    refresh_expires_at: now + chrono::Duration::hours(1),
                    refresh_epoch: 0,
                    step_up_expires_at: None,
                    active_device_id: None,
                    unlocked_vault: None,
                },
            )
            .await;
        assert!(matches!(res_c, Err(DesktopError::SessionLocked(_))));

        // Verify Login B is still Authenticated with intact, unpurged tokens.
        {
            let slot = lock_unpoisoned(&state.session);
            match &*slot {
                SessionSlot::Authenticated {
                    handle, session_id, ..
                } => {
                    assert_eq!(*session_id, sid_b);
                    assert!(!handle.is_purged(), "Login B handle must remain unpurged");
                    let tok = handle.with_lock(|s| s.access_token.expose_secret().to_owned());
                    assert_eq!(tok, "tok_live_b");
                }
                other => panic!("expected Login B Authenticated slot, got {other:?}"),
            }
        }

        let _ = server_task.await;
        let reqs = lock_unpoisoned(&captured_requests).clone();
        assert_eq!(reqs.len(), 2, "expected 2 stale-login logout revocations");
        assert!(
            reqs[0].contains("Bearer tok_stale_a_intact"),
            "Phase-2 stale abort must send intact non-empty token, got: {}",
            reqs[0]
        );
        assert!(
            reqs[1].contains("Bearer tok_stale_c_intact"),
            "Phase-1 stale abort must send intact non-empty token, got: {}",
            reqs[1]
        );
    }

    #[tokio::test]
    async fn refresh_session_revokes_orphaned_rotated_tokens_when_concurrent_logout_wins() {
        let base = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        let harness = build_refresh_harness(base, 300, 3600).await;

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *lock_unpoisoned(&harness.mock_cfg.pause_gate) =
            Some((Arc::clone(&entered), Arc::clone(&release)));

        let state_clone = Arc::clone(&harness.state);
        let refresh_task = tokio::spawn(async move { state_clone.refresh_session().await });
        entered.notified().await;

        // Explicit logout transitions slot to Unauthenticated while refresh is in flight.
        let logout_res = harness.state.logout().await.unwrap();
        assert!(logout_res.local_session_cleared);
        assert_eq!(
            harness.state.session_state().status,
            SessionLifecycleStatus::Unauthenticated
        );

        // Release the in-flight refresh response carrying newly rotated server tokens.
        release.notify_one();

        let err = refresh_task.await.unwrap().unwrap_err();
        assert!(matches!(err, DesktopError::SessionLocked(_)));
        assert_eq!(
            harness.state.session_state().status,
            SessionLifecycleStatus::Unauthenticated
        );
        assert!(harness.session_handle.is_purged());
        assert!(harness.vault_handle.is_purged());
        assert!(harness.pt_handle.is_purged());

        let logouts = lock_unpoisoned(&harness.mock_cfg.seen_logout_auths).clone();
        assert!(
            logouts.iter().any(|h| h == "Bearer initial-access-token"),
            "explicit logout must revoke initial token; got: {logouts:?}"
        );
        assert!(
            logouts.iter().any(|h| h == "Bearer rotated-access-token-1"),
            "in-flight refresh observing Unauthenticated must best-effort revoke newly rotated token; got: {logouts:?}"
        );
        harness.server_handle.abort();
    }

    #[test]
    fn dpop_secret_purged_and_authoritative_refresh_revocation_codes() {
        let purged_err =
            map_dpop_missing_to_vault_locked(CliError::Crypto(CryptoError::SecretPurged));
        assert!(matches!(purged_err, DesktopError::VaultLocked(_)));

        let missing_err = map_dpop_missing_to_vault_locked(CliError::Server {
            status: 401,
            code: "DPOP_PROOF_MISSING".to_owned(),
            message: "missing".to_owned(),
            retry_after_seconds: None,
        });
        assert!(matches!(missing_err, DesktopError::VaultLocked(_)));

        for code in [
            "SESSION_REVOKED",
            "ACCOUNT_INACTIVE",
            "DPOP_DEVICE_REVOKED",
            "DPOP_SESSION_DEVICE_MISMATCH",
        ] {
            let err = DesktopError::Server {
                status: 403,
                code: code.to_owned(),
                message: "revoked".to_owned(),
                retry_after_seconds: None,
            };
            assert!(
                DesktopAppState::is_authoritative_refresh_revocation(&err),
                "expected {code} to trigger authoritative refresh revocation"
            );
        }
    }

    #[test]
    fn purge_session_for_revoked_device_covers_pending_totp_locked_and_new_session_slots() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);
        let now = state.now();
        let expected_sid = Uuid::new_v4();
        let other_sid = Uuid::new_v4();
        let revoked_dev = DeviceId::new("dev_revoked_slot").unwrap();
        let other_dev = DeviceId::new("dev_other_slot").unwrap();

        let make_handle = |sid: Uuid, dev: &str| {
            state.session_registry.register_secret(LocalSession {
                version: SESSION_SCHEMA_VERSION,
                server_url: "http://127.0.0.1:8443".to_owned(),
                user_id: "usr_slot_test".to_owned(),
                username: "slot@veil.test".to_owned(),
                session_id: sid,
                role: "editor".to_owned(),
                access_token: SecretText::new("tok_slot".to_owned()),
                refresh_token: SecretText::new("ref_slot".to_owned()),
                access_expires_at: now + chrono::Duration::minutes(10),
                refresh_expires_at: now + chrono::Duration::hours(1),
                totp_enrolled: true,
                step_up_token: None,
                step_up_verified_at: None,
                step_up_expires_at: None,
                active_device_id: Some(dev.to_owned()),
            })
        };

        // 1. Locked with DIFFERENT device must remain untouched.
        *lock_unpoisoned(&state.session) = SessionSlot::Locked {
            user_id: "usr_slot_test".to_owned(),
            username: "slot@veil.test".to_owned(),
            role: "editor".to_owned(),
            totp_enrolled: true,
            active_device_id: Some(other_dev.as_str().to_owned()),
        };
        let (purged, _) =
            state.purge_session_for_revoked_device_if_matching(expected_sid, &revoked_dev, true);
        assert!(!purged);
        assert_eq!(state.session_state().status, SessionLifecycleStatus::Locked);

        // 2. PendingTotp with DIFFERENT device must remain untouched; REVOKED device MUST purge.
        for (dev, force, expect_purged) in [
            (other_dev.as_str(), true, false),
            (revoked_dev.as_str(), false, true),
        ] {
            let pending = make_handle(other_sid, dev);
            *lock_unpoisoned(&state.session) = SessionSlot::PendingTotp {
                handle: pending.clone(),
                user_id: "usr_slot_test".to_owned(),
                username: "slot@veil.test".to_owned(),
                session_id: other_sid,
                role: "editor".to_owned(),
                totp_enrolled: true,
                access_expires_at: now + chrono::Duration::minutes(10),
                active_device_id: Some(dev.to_owned()),
            };
            let (purged, _) = state.purge_session_for_revoked_device_if_matching(
                expected_sid,
                &revoked_dev,
                force,
            );
            assert_eq!(purged, expect_purged);
            assert_eq!(pending.is_purged(), expect_purged);
            if expect_purged {
                assert_eq!(
                    state.session_state().status,
                    SessionLifecycleStatus::Unauthenticated
                );
                assert!(state.session_state().active_device_id.is_none());
            } else {
                assert_eq!(
                    state.session_state().status,
                    SessionLifecycleStatus::PendingTotp
                );
            }
        }

        // 3. Brand-new Authenticated session (different session_id) carrying REVOKED device
        //    MUST ALSO be purged -> Unauthenticated.
        let new_auth_handle = make_handle(other_sid, revoked_dev.as_str());
        *lock_unpoisoned(&state.session) = SessionSlot::Authenticated {
            handle: new_auth_handle.clone(),
            user_id: "usr_slot_test".to_owned(),
            username: "slot@veil.test".to_owned(),
            session_id: other_sid,
            role: "editor".to_owned(),
            totp_enrolled: true,
            totp_verified: true,
            access_expires_at: now + chrono::Duration::minutes(10),
            refresh_expires_at: now + chrono::Duration::hours(1),
            refresh_epoch: 0,
            step_up_expires_at: None,
            active_device_id: Some(revoked_dev.as_str().to_owned()),
            unlocked_vault: None,
        };
        let (purged, _) =
            state.purge_session_for_revoked_device_if_matching(expected_sid, &revoked_dev, false);
        assert!(purged);
        assert!(new_auth_handle.is_purged());
        assert_eq!(
            state.session_state().status,
            SessionLifecycleStatus::Unauthenticated
        );
        assert!(state.session_state().active_device_id.is_none());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn self_device_revocation_advances_logout_epoch_and_wipes_encrypted_drafts_h3() {
        use std::sync::atomic::Ordering;
        use veil_core::{ResourceId, UserId, WorkspaceId};
        use veil_crypto::draft::{DraftEditorKind, DraftMetadata, DraftRecipientPublicKey};
        use veil_crypto::memory::{MemoryLockPolicy, PurgeRegistry, SecretBuffer};
        use veil_crypto::{CipherSuite, HybridClientKeyPair};

        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        let now = state.now();
        let uid = UserId::new("usr_h3_drafts").unwrap();
        let ws = WorkspaceId::new("ws_h3_drafts").unwrap();
        let res1 = ResourceId::new("res_h3_doc1").unwrap();
        let res2 = ResourceId::new("res_h3_doc2").unwrap();
        let dev_a = DeviceId::new("dev_h3_alpha").unwrap();
        let dev_b = DeviceId::new("dev_h3_beta").unwrap();
        let kp_a = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let kp_b = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let reg = PurgeRegistry::new();

        let seed_draft = |res: &ResourceId, dev: &DeviceId, kp: &HybridClientKeyPair| {
            let meta = DraftMetadata {
                original_filename: "notes.txt".to_owned(),
                virtual_path: "/notes.txt".to_owned(),
                editor_kind: DraftEditorKind::Basic,
                base_blob_id: Some("blob_base".to_owned()),
                base_blob_version: 1,
                base_key_version: 1,
                saved_at: now,
                plaintext_bytes: 5,
                plaintext_sha256: sha2::Sha256::digest(b"hello").into(),
            };
            let pt = SecretBuffer::with_policy(b"hello", MemoryLockPolicy::BestEffort).unwrap();
            state
                .draft_store
                .put_draft(
                    &uid,
                    dev,
                    &ws,
                    res,
                    DraftRecipientPublicKey::Hybrid(kp.public_key()),
                    &meta,
                    &pt,
                    CipherSuite::Aes256Gcm,
                    &reg,
                )
                .unwrap();
        };

        // 1. Revoking a NON-current device wipes ONLY that device's drafts, preserving dev_a drafts.
        seed_draft(&res1, &dev_a, &kp_a);
        seed_draft(&res2, &dev_b, &kp_b);
        state
            .wipe_user_device_drafts_best_effort(uid.as_str(), &dev_b)
            .await;
        assert_eq!(
            state
                .draft_store
                .list_headers_for_user_device(&uid, &dev_b)
                .unwrap()
                .len(),
            0,
            "non-current revoked device drafts must be wiped"
        );
        assert_eq!(
            state
                .draft_store
                .list_headers_for_user_device(&uid, &dev_a)
                .unwrap()
                .len(),
            1,
            "current active device drafts must remain untouched when revoking another device"
        );

        // 2. Self-revocation in Authenticated, Locked, and PendingTotp MUST increment logout_epoch
        //    AND wipe all local .vdraft files for the user.
        let epoch_before = state.logout_epoch.load(Ordering::SeqCst);
        let sid = Uuid::new_v4();
        let handle = state.session_registry.register_secret(LocalSession {
            version: SESSION_SCHEMA_VERSION,
            server_url: "http://127.0.0.1:8443".to_owned(),
            user_id: uid.as_str().to_owned(),
            username: "h3@veil.test".to_owned(),
            session_id: sid,
            role: "editor".to_owned(),
            access_token: SecretText::new("tok_h3".to_owned()),
            refresh_token: SecretText::new("ref_h3".to_owned()),
            access_expires_at: now + chrono::Duration::minutes(10),
            refresh_expires_at: now + chrono::Duration::hours(1),
            totp_enrolled: true,
            step_up_token: None,
            step_up_verified_at: None,
            step_up_expires_at: None,
            active_device_id: Some(dev_a.as_str().to_owned()),
        });
        *lock_unpoisoned(&state.session) = SessionSlot::Authenticated {
            handle,
            user_id: uid.as_str().to_owned(),
            username: "h3@veil.test".to_owned(),
            session_id: sid,
            role: "editor".to_owned(),
            totp_enrolled: true,
            totp_verified: true,
            access_expires_at: now + chrono::Duration::minutes(10),
            refresh_expires_at: now + chrono::Duration::hours(1),
            refresh_epoch: 0,
            step_up_expires_at: None,
            active_device_id: Some(dev_a.as_str().to_owned()),
            unlocked_vault: None,
        };
        let (purged, _) = state.purge_session_for_revoked_device_if_matching(sid, &dev_a, false);
        assert!(purged);
        assert_eq!(state.logout_epoch.load(Ordering::SeqCst), epoch_before + 1);
        assert_eq!(
            state
                .draft_store
                .list_headers_for_user_device(&uid, &dev_a)
                .unwrap()
                .len(),
            0,
            "self-revocation from Authenticated must wipe user drafts on disk"
        );

        // Locked branch
        seed_draft(&res1, &dev_a, &kp_a);
        *lock_unpoisoned(&state.session) = SessionSlot::Locked {
            user_id: uid.as_str().to_owned(),
            username: "h3@veil.test".to_owned(),
            role: "editor".to_owned(),
            totp_enrolled: true,
            active_device_id: Some(dev_a.as_str().to_owned()),
        };
        let (purged_locked, _) =
            state.purge_session_for_revoked_device_if_matching(sid, &dev_a, false);
        assert!(purged_locked);
        assert_eq!(state.logout_epoch.load(Ordering::SeqCst), epoch_before + 2);
        assert_eq!(
            state
                .draft_store
                .list_headers_for_user_device(&uid, &dev_a)
                .unwrap()
                .len(),
            0,
            "self-revocation from Locked must wipe user drafts on disk"
        );

        // PendingTotp branch
        seed_draft(&res1, &dev_a, &kp_a);
        let pending_handle = state.session_registry.register_secret(LocalSession {
            version: SESSION_SCHEMA_VERSION,
            server_url: "http://127.0.0.1:8443".to_owned(),
            user_id: uid.as_str().to_owned(),
            username: "h3@veil.test".to_owned(),
            session_id: sid,
            role: "editor".to_owned(),
            access_token: SecretText::new("tok_h3_p".to_owned()),
            refresh_token: SecretText::new("ref_h3_p".to_owned()),
            access_expires_at: now + chrono::Duration::minutes(10),
            refresh_expires_at: now + chrono::Duration::hours(1),
            totp_enrolled: true,
            step_up_token: None,
            step_up_verified_at: None,
            step_up_expires_at: None,
            active_device_id: Some(dev_a.as_str().to_owned()),
        });
        *lock_unpoisoned(&state.session) = SessionSlot::PendingTotp {
            handle: pending_handle,
            user_id: uid.as_str().to_owned(),
            username: "h3@veil.test".to_owned(),
            session_id: sid,
            role: "editor".to_owned(),
            totp_enrolled: true,
            access_expires_at: now + chrono::Duration::minutes(10),
            active_device_id: Some(dev_a.as_str().to_owned()),
        };
        let (purged_pending, _) =
            state.purge_session_for_revoked_device_if_matching(sid, &dev_a, false);
        assert!(purged_pending);
        assert_eq!(state.logout_epoch.load(Ordering::SeqCst), epoch_before + 3);
        assert_eq!(
            state
                .draft_store
                .list_headers_for_user_device(&uid, &dev_a)
                .unwrap()
                .len(),
            0,
            "self-revocation from PendingTotp must wipe user drafts on disk"
        );
    }
}
