//! Command dispatch library for the Veil Phase 1 CLI.
//!
//! Implements account registration, login with mandatory TOTP MFA verification,
//! RFC 6238 TOTP enrollment/confirmation/step-up, X25519 device keypair generation
//! and public-key-only server enrollment, encrypted local keystore persistence,
//! session inspection (`whoami`), logout, and the full end-to-end zero-knowledge
//! workspace and document lifecycle (`workspace create/mount`, `encrypt`, `list`,
//! `open`, `update`, and `share`).

#![forbid(unsafe_code)]

pub mod capability;
pub mod client;
pub mod commands;
pub mod commitment;
pub mod envelope_codec;
pub mod error;
pub mod identity_pins;
pub mod keystore;
pub mod root_keystore;
pub mod secret;
pub mod session;
pub mod verification_gate;
pub mod workspace_state;

use core::fmt;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use veil_core::ClientEnvironmentConfig;
use veil_crypto::{
    CipherSuite, ENVELOPE_FORMAT_VERSION, KdfParams, KeyWrapAlgorithm, PurgeRegistry,
};
use veil_storage::{
    BearerToken, NEXTCLOUD_VEIL_ROOT_DIR, NextcloudWebDavAuth, NextcloudWebDavConfig, SecretString,
};
use zeroize::{Zeroize as _, Zeroizing};

pub use crate::capability::{
    CAPABILITY_CLAIM_SIGNING_DOMAIN, CAPABILITY_PINS_FILENAME, CAPABILITY_PINS_SCHEMA_VERSION,
    CAPABILITY_SIGNATURE_ALGORITHM, CapabilityAccessMode, CapabilityClaimsDto, CapabilityKeyPin,
    CapabilityPinStore, CapabilityPublicKeyDto, ExpectedCapabilityContext,
    SignedCapabilityClaimDto, ephemeral_retrieve_best_available, ephemeral_retrieve_verified,
    is_editable_probe_fallback_code,
};
pub use crate::client::{
    AccountRootIdentitySummaryDto, AccountSummaryDto, AppendDeviceRosterResponseDto,
    AppendWorkspaceAuthorityResponseDto, AuditCheckpointDto, AuditCheckpointSnapshotResponseDto,
    AuditLogEntryDto, BlobFreshnessCommitmentInputDto, CommitResourceBlobRequestDto,
    CommitResourceBlobResponseDto, CreateExchangeSessionResponseDto,
    CreateResourceEnvelopesResponseDto, DEVICE_ID_HEADER, DPOP_HEADER, DeviceKeyDto, DeviceListDto,
    DeviceRevokeDto, DeviceRosterEntryDto, DeviceRosterStatementDto, DeviceRosterStatementInputDto,
    DeviceSelfPopProof, DocumentEditLeaseResponseDto, EditLeaseEntryDto, GetEditLeaseResponseDto,
    HistoricalSignerRosterResponseDto, IssuedSessionDto, KeyEnvelopeAccessResponseDto,
    KeyRotateResponseDto, MAX_DEVICE_KEY_PAGES, PreparedAcquireEditLeaseRequest,
    PreparedReleaseEditLeaseRequest, PresignedEditLeaseRelease, RegisterIdentityRootResponseDto,
    ReleaseEditLeaseResponseDto, ResetIdentityRootResponseDto, RoleRevokeResponseDto,
    STEP_UP_HEADER, SessionProfileDto, ShareResourceEnvelopesResponseDto,
    SignedUserDevicePublicKeysResponseDto, StepUpAssertionDto, TotpEnrollmentDto,
    UserDevicePublicKeyDto, UserDevicePublicKeysResponseDto, VeilApiClient,
    WKEK_EPOCH_STATUS_ACTIVE, WKEK_EPOCH_STATUS_STALE, WKEK_STALE_REASON_ACCOUNT_REVOKED,
    WKEK_STALE_REASON_DEVICE_REVOKED, WKEK_STALE_REASON_ENVELOPE_REVOKED,
    WKEK_STALE_REASON_MEMBER_ROLE_REVOKED, WkekEpochCommitmentDto, WkekEpochCommitmentInputDto,
    WorkspaceAuthorityChainResponseDto, WorkspaceAuthorityMemberDto,
    WorkspaceAuthorityStatementDto, WorkspaceAuthorityStatementInputDto,
    WorkspaceEditLeasesResponseDto, WorkspaceRoleAssignmentDto, WorkspaceRolesListDto,
    WorkspaceWrappedDekDto, WorkspaceWrappedDekInputDto, WrappedEnvelopeInputDto,
    WrappedKeyEnvelopeDto,
};
pub use crate::commands::admin::{
    AUDIT_CHECKPOINT_PIN_FILENAME, AUDIT_CHECKPOINT_PIN_SCHEMA_VERSION, AUDIT_HASH_DOMAIN,
    AuditCheckpointPinFile, AuditCheckpointVerifyOutput, GENESIS_AUDIT_HASH,
    audit_checkpoint_dto_to_signed, checkpoints_equal_ct, compute_audit_entry_hash,
    fetch_paginated_audit_checkpoint_snapshot, verify_audit_chain_segment,
    verify_audit_checkpoint_snapshot_against_anchor,
};
pub use crate::commands::{CliClock, CommandContext};
pub use crate::commitment::{
    CallerCommitmentSignerCoords, ExtractedBlobCommitment, PrefetchedBlobVerificationInputs,
    VerifiedBlobCommitmentOutcome, build_signed_blob_commitment,
    extract_and_cross_check_blob_commitment, persist_resource_commitment_pin,
    prefetch_commitment_verification_inputs, resolve_caller_commitment_signer_coords, sha256_bytes,
    sha256_hex_lowercase, verify_commit_resource_blob_response,
    verify_create_resource_envelopes_response, verify_fetched_blob_commitment,
    verify_fetched_blob_commitment_sync, verify_key_rotate_response,
    verify_opened_manifest_commitment, verify_opened_manifest_commitment_sync,
};
pub use crate::envelope_codec::{
    DekWrappingMode, PreUnlockedWorkspaceKey, RecipientDevicePublicKey, UnwrappedDocumentDek,
    WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    collect_verified_caller_active_devices, envelope_is_pq_hybrid, find_active_device_envelope,
    manifest_resource_attr_key, unwrap_dek_with_workspace_key_from_server,
    unwrap_document_dek_dual_mode, verify_server_device_against_local_keystore,
    wrap_algorithm_for_recipient, wrap_dek_with_workspace_key_for_server,
};
pub use crate::error::{
    CliError, ERR_AUDIT_ANCHORING_UNAVAILABLE, ERR_AUDIT_ROLLBACK_DETECTED,
    ERR_BLOB_COMMITMENT_INVALID, ERR_BLOB_COMMITMENT_REQUIRED, ERR_BLOB_ROLLBACK_DETECTED,
    ERR_COMMITMENT_CONFLICT, ERR_DEVICE_PAIRING_SAS_MISMATCH, ERR_DEVICE_ROSTER_EQUIVOCATION,
    ERR_DEVICE_ROSTER_ROLLBACK, ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH,
    ERR_MANIFEST_ROLLBACK_DETECTED, ERR_PQ_HYBRID_KEM_REQUIRED, ERR_SIGNED_AUTHORITY_REQUIRED,
    ERR_WKEK_COMMITMENT_INVALID, ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
    ERR_WORKSPACE_AUTHORITY_INVALID,
};
pub use crate::identity_pins::{
    DirectoryDeviceView, IDENTITY_PINS_FILENAME, IDENTITY_PINS_SCHEMA_VERSION, IdentityPin,
    IdentityPinStore, IdentityPinsSnapshot, IdentityTrustLevel, VerifiedRosterOutcome,
    verify_directory_devices_against_roster,
};
pub use crate::keystore::{
    CRYPTO_POSTURE_CLASSICAL_X25519, CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768,
    EncryptedDeviceKeystore, HybridSignedDeviceKeypair, KEYSTORE_FORMAT_VERSION,
    KEYSTORE_FORMAT_VERSION_V1, KEYSTORE_FORMAT_VERSION_V2, KEYSTORE_FORMAT_VERSION_V3,
    KEYSTORE_SALT_LEN, KeystoreKdfMetadata, UnlockedDeviceKeypair,
};
pub use crate::root_keystore::{
    EncryptedAccountRootKeystore, ROOT_KEYSTORE_FORMAT_VERSION, ROOT_KEYSTORE_SALT_LEN,
    RootKeystore,
};
pub use crate::secret::{ScriptedSecretInput, SecretInput, SecretText, StdioSecretInput};
pub use crate::session::{
    DEVICES_SUBDIR, IDENTITIES_SUBDIR, LocalSession, SESSION_FILENAME, SESSION_SCHEMA_VERSION,
    SessionStore,
};
pub use crate::verification_gate::{
    CODE_DEVICE_ROSTER_EQUIVOCATION, CODE_DEVICE_ROSTER_ROLLBACK, CODE_DEVICE_ROSTER_UNVERIFIED,
    CODE_IDENTITY_KEY_MISMATCH, CODE_PQ_HYBRID_KEM_REQUIRED, CODE_SIGNED_AUTHORITY_REQUIRED,
    CODE_WKEK_COMMITMENT_INVALID, CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
    CODE_WORKSPACE_AUTHORITY_INVALID, EpochVerificationMode, MAX_WKEK_COMMITMENT_CHAIN_HOPS,
    PrefetchedWorkspaceEpoch, StaleRevokedSignerWarning, VerificationGateError,
    VerifiedEpochPinUpdates, VerifiedRecipientDevice, VerifiedUnlockedWorkspaceEpoch,
    VerifiedWorkspaceAuthorityChain, fetch_and_verify_workspace_authority,
    persist_verified_epoch_pins, prefetch_and_verify_workspace_epoch_metadata,
    recipient_pubkey_from_roster_entry, reconcile_verified_authority_with_prefetched,
    update_authority_pin_fields, update_wkek_pin_fields, verify_and_unlock_workspace_epoch,
    verify_and_unwrap_prefetched_epoch, verify_recipient_devices_against_roster,
};
pub use crate::workspace_state::{
    LocalWorkspaceState, LocalWorkspaceStateV2, ResourceCommitmentPinV2, WORKSPACE_STATE_VERSION,
    WORKSPACE_STATE_VERSION_V1, WORKSPACE_STATE_VERSION_V2, WORKSPACES_SUBDIR,
    WorkspaceSecurityPinV2, WorkspaceStateStore,
};

/// CLI selector for the active blind storage backend (`--storage-backend` / `VEIL_STORAGE_BACKEND`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliStorageBackendKind {
    /// Direct Nextcloud `WebDAV` HTTPS blind storage (`NextcloudWebDavBackend`).
    #[value(name = "nextcloud")]
    Nextcloud,
    /// Legacy local Nextcloud desktop sync folder (`NextcloudSyncBackend`).
    #[value(name = "nextcloud-local", alias = "nextcloud_local")]
    NextcloudLocal,
}

impl CliStorageBackendKind {
    /// Returns the canonical lowercase backend identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nextcloud => "nextcloud",
            Self::NextcloudLocal => "nextcloud-local",
        }
    }
}

/// Resolved blind storage configuration for `veil-cli`.
///
/// Guarantees zero credential leakage in [`fmt::Debug`] (passwords, bearer tokens,
/// and any embedded URL credentials are always redacted).
#[derive(Clone)]
pub enum CliStorageConfig {
    /// Direct Nextcloud `WebDAV` HTTPS blind storage (`NextcloudWebDavBackend`).
    NextcloudWebDav(Box<NextcloudWebDavConfig>),
    /// Legacy local Nextcloud desktop sync folder (`NextcloudSyncBackend`).
    NextcloudLocal {
        /// Local Nextcloud sync root housing `Veil/<opaque-workspace-id>/<opaque-blob-id>`.
        sync_root: PathBuf,
    },
    /// No storage backend configured (non-storage commands still succeed; storage commands fail closed).
    Unconfigured,
}

impl CliStorageConfig {
    /// Returns the canonical backend kind label (`"nextcloud"`, `"nextcloud-local"`, or `"unconfigured"`).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::NextcloudWebDav(_) => "nextcloud",
            Self::NextcloudLocal { .. } => "nextcloud-local",
            Self::Unconfigured => "unconfigured",
        }
    }

    /// Resolves and validates the active CLI storage configuration from parsed [`Cli`] flags
    /// and an injectable environment-variable lookup closure (avoiding `unsafe` env mutation).
    ///
    /// When `cli.command` uses blind storage and direct Nextcloud `WebDAV` is selected without
    /// `VEIL_NEXTCLOUD_APP_PASSWORD` or `VEIL_NEXTCLOUD_BEARER_TOKEN`, reads the app password
    /// securely via `prompt_secret` (if provided).
    pub fn from_cli_and_env_os_lookup<'p, 's, 'w, F>(
        cli: &Cli,
        env_lookup: F,
        prompt_secret: Option<(&'p mut (dyn SecretInput + 's), &'p mut (dyn io::Write + 'w))>,
    ) -> Result<Self, CliError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let env_cfg = ClientEnvironmentConfig::from_lookup(|k| {
            env_lookup(k).and_then(|v| v.into_string().ok())
        });
        let plan = resolve_storage_plan(cli, &env_lookup, &env_cfg, prompt_secret)?;
        Ok(plan.storage)
    }
}

impl fmt::Debug for CliStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NextcloudWebDav(cfg) => f.debug_tuple("NextcloudWebDav").field(cfg).finish(),
            Self::NextcloudLocal { sync_root } => f
                .debug_struct("NextcloudLocal")
                .field("sync_root", sync_root)
                .finish(),
            Self::Unconfigured => f.write_str("Unconfigured"),
        }
    }
}

/// Top-level Veil CLI argument parser.
#[derive(Parser)]
#[command(
    name = "veil",
    version,
    about = "Veil Zero-Knowledge Document Management CLI",
    propagate_version = true
)]
#[allow(clippy::struct_excessive_bools)]
pub struct Cli {
    /// Base URL of the Veil Orchestration Server.
    #[arg(long, alias = "server", env = "VEIL_SERVER_URL", global = true)]
    pub server_url: Option<String>,

    /// Directory for storing owner-only CLI session state and encrypted device keystores.
    #[arg(long, env = "VEIL_CONFIG_DIR", global = true)]
    pub config_dir: Option<PathBuf>,

    /// Active blind storage backend (`nextcloud` for direct HTTPS `WebDAV`, `nextcloud-local` for local sync folder).
    #[arg(long, value_enum, env = "VEIL_STORAGE_BACKEND", global = true)]
    pub storage_backend: Option<CliStorageBackendKind>,

    /// Base HTTPS URL of the Nextcloud server for direct `WebDAV` blind storage (e.g. `https://cloud.example.com`; also read from `VEIL_NEXTCLOUD_URL` when Nextcloud `WebDAV` is active).
    #[arg(long, global = true)]
    pub nextcloud_url: Option<String>,

    /// Nextcloud username for direct `WebDAV` blind storage (`/remote.php/dav/files/<user>/...`).
    #[arg(long, env = "VEIL_NEXTCLOUD_USER", global = true)]
    pub nextcloud_user: Option<String>,

    /// Remote root folder path under the user's Nextcloud files root (defaults to `Veil`).
    #[arg(long, env = "VEIL_NEXTCLOUD_ROOT_PATH", global = true)]
    pub nextcloud_root: Option<String>,

    /// Allow plaintext `http://` ONLY for loopback Nextcloud `WebDAV` endpoints (`127.0.0.1`, `::1`, `localhost`; also read from `VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP`).
    #[arg(long, global = true, default_value_t = false)]
    pub nextcloud_allow_insecure_http: bool,

    /// Optional path to a PEM-encoded custom CA certificate bundle for enterprise self-signed Nextcloud TLS (also read from `VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH`).
    #[arg(long, global = true)]
    pub nextcloud_custom_ca_pem_path: Option<PathBuf>,

    /// Read the Nextcloud app password from stdin instead of a hidden interactive prompt.
    #[arg(long, global = true, default_value_t = false)]
    pub nextcloud_password_stdin: bool,

    /// Local Nextcloud sync root housing `/Veil/<opaque-workspace-id>/<opaque-blob-id>` (`nextcloud-local` mode; `VEIL_SYNC_ROOT` / `VEIL_NEXTCLOUD_SYNC_DIR` are read when `--storage-backend nextcloud-local` / `VEIL_STORAGE_BACKEND=nextcloud-local` is active).
    #[arg(long, global = true)]
    pub sync_root: Option<PathBuf>,

    /// Optional 64-hex SHA-256 fingerprint pin for the server's Ed25519 capability verifying key.
    #[arg(long, env = "VEIL_SERVER_CAPABILITY_KEY_FINGERPRINT", global = true)]
    pub server_capability_key_fingerprint: Option<String>,

    /// Phase-3 client-side enforcement: require signed `BlobFreshnessCommitments` on every blob and
    /// manifest read, failing closed even for resources without an existing local pin
    /// (also read from `VEIL_REQUIRE_BLOB_COMMITMENTS`).
    #[arg(long, global = true, default_value_t = false)]
    pub require_blob_commitments: bool,

    /// Emit machine-readable JSON output to stdout.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

impl fmt::Debug for Cli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sanitized_server_url = self.server_url.as_deref().map(sanitize_url_for_display);
        let sanitized_nextcloud_url = self.nextcloud_url.as_deref().map(sanitize_url_for_display);
        f.debug_struct("Cli")
            .field("server_url", &sanitized_server_url)
            .field("config_dir", &self.config_dir)
            .field("storage_backend", &self.storage_backend)
            .field("nextcloud_url", &sanitized_nextcloud_url)
            .field("nextcloud_user", &self.nextcloud_user)
            .field("nextcloud_root", &self.nextcloud_root)
            .field(
                "nextcloud_allow_insecure_http",
                &self.nextcloud_allow_insecure_http,
            )
            .field(
                "nextcloud_custom_ca_pem_path",
                &self.nextcloud_custom_ca_pem_path,
            )
            .field("nextcloud_password_stdin", &self.nextcloud_password_stdin)
            .field("sync_root", &self.sync_root)
            .field(
                "server_capability_key_fingerprint",
                &self.server_capability_key_fingerprint,
            )
            .field("require_blob_commitments", &self.require_blob_commitments)
            .field("json", &self.json)
            .field("command", &self.command)
            .finish()
    }
}

/// Supported Veil CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Register a new Veil user account.
    Register(RegisterArgs),

    /// Authenticate with the Orchestration Server and store a local session.
    Login(LoginArgs),

    /// Revoke the active session on the server and wipe local session tokens.
    Logout,

    /// Display the active authenticated account, session, and enrolled device status.
    Whoami,

    /// Manage RFC 6238 TOTP MFA enrollment and step-up verification.
    Totp(TotpArgs),

    /// Manage per-account root signing identity (`RSK_u`/`RPK_u`), pins, and offline Recovery Key.
    Identity(IdentityArgs),

    /// Manage client X25519/PQ device keypairs, pairing, and public-key registrations.
    Device(DeviceArgs),

    /// Create or mount workspace-partitioned opaque storage folders.
    Workspace(WorkspaceArgs),

    /// Encrypt a local file client-side, push opaque ciphertext to blind storage, and publish wrapped DEK.
    #[command(alias = "upload")]
    Encrypt(EncryptArgs),

    /// Perform VFS-safe listing of a workspace by decrypting only the workspace manifest after policy verification.
    List(ListArgs),

    /// Policy-check, verify Ed25519 capability claim, and decrypt a document strictly in memory.
    #[command(alias = "download")]
    Open(OpenArgs),

    /// Re-encrypt an updated document with rotated DEK and fresh CSPRNG nonces after verifying Editable capability.
    Update(UpdateArgs),

    /// Client-side re-wrap a document or workspace key for another authorized user's active device key(s).
    Share(ShareArgs),

    /// Administrative audit-log checkpoint verification and pinning commands (ADR-005 §3.5.4).
    Admin(AdminArgs),

    /// Display configured endpoints and supported cryptographic suites.
    Status,
}

/// Arguments for `veil admin`.
#[derive(Debug, Args)]
pub struct AdminArgs {
    /// Administrative subcommand to execute.
    #[command(subcommand)]
    pub command: AdminCommand,
}

/// Subcommands under `veil admin`.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Verify or locally pin server audit-log checkpoints (ADR-005 §3.5.4).
    AuditCheckpoint(AdminAuditCheckpointArgs),

    /// Shorthand alias for `veil admin audit-checkpoint verify` (ADR-005 §3.5.4).
    #[command(name = "audit-verify")]
    AuditVerify(AdminAuditCheckpointVerifyArgs),
}

/// Arguments for `veil admin audit-checkpoint`.
#[derive(Debug, Args)]
pub struct AdminAuditCheckpointArgs {
    /// Audit checkpoint verification or pinning action.
    #[command(subcommand)]
    pub command: AdminAuditCheckpointCommand,
}

/// Subcommands under `veil admin audit-checkpoint`.
#[derive(Debug, Subcommand)]
pub enum AdminAuditCheckpointCommand {
    /// Verify server audit-log checkpoints and hash-chain continuity against local pin and/or external anchor.
    Verify(AdminAuditCheckpointVerifyArgs),

    /// Verify server audit-log checkpoints and initialize/update the local owner-only pin file.
    Pin(AdminAuditCheckpointPinArgs),
}

/// Arguments for `veil admin audit-checkpoint verify` and `veil admin audit-verify`.
#[derive(Debug, Args)]
pub struct AdminAuditCheckpointVerifyArgs {
    /// Optional path to the local owner-only audit checkpoint pin file (defaults to `<config-dir>/audit-checkpoint-pin.json`).
    #[arg(long)]
    pub pin_file: Option<PathBuf>,

    /// Optional path to an external WORM anchor JSON file (`SignedAuditCheckpoint`, `AuditCheckpointDto`, or `AuditCheckpointPinFile`).
    #[arg(long)]
    pub anchor_file: Option<PathBuf>,

    /// Optional out-of-band Base64-encoded 32-byte Ed25519 audit checkpoint verifying key.
    #[arg(long, alias = "checkpoint-verifying-key-b64")]
    pub verifying_key_b64: Option<String>,

    /// Verify without writing or advancing the local audit checkpoint pin file.
    #[arg(long, default_value_t = false)]
    pub no_update_pin: bool,

    /// Optional active local v3 device identifier used for mandatory `DPoP` authentication.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh 6-digit RFC 6238 TOTP code from stdin when step-up verification is required.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil admin audit-checkpoint pin`.
#[derive(Debug, Args)]
pub struct AdminAuditCheckpointPinArgs {
    /// Optional path to the local owner-only audit checkpoint pin file (defaults to `<config-dir>/audit-checkpoint-pin.json`).
    #[arg(long)]
    pub pin_file: Option<PathBuf>,

    /// Optional path to an external WORM anchor JSON file to cross-verify before pinning.
    #[arg(long)]
    pub anchor_file: Option<PathBuf>,

    /// Optional out-of-band Base64-encoded 32-byte Ed25519 audit checkpoint verifying key.
    #[arg(long, alias = "checkpoint-verifying-key-b64")]
    pub verifying_key_b64: Option<String>,

    /// Optional active local v3 device identifier used for mandatory `DPoP` authentication.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh 6-digit RFC 6238 TOTP code from stdin when step-up verification is required.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// CLI selector for supported payload AEAD cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum CliCipherSuite {
    /// AES-256-GCM (NIST SP 800-38D).
    #[default]
    #[value(name = "aes256gcm", alias = "aes-256-gcm")]
    Aes256Gcm,
    /// ChaCha20-Poly1305 (RFC 8439).
    #[value(name = "chacha20poly1305", alias = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

impl From<CliCipherSuite> for CipherSuite {
    fn from(value: CliCipherSuite) -> Self {
        match value {
            CliCipherSuite::Aes256Gcm => Self::Aes256Gcm,
            CliCipherSuite::ChaCha20Poly1305 => Self::ChaCha20Poly1305,
        }
    }
}

/// Arguments for `veil register`.
#[derive(Debug, Args)]
pub struct RegisterArgs {
    /// Account email address or username.
    #[arg(long, alias = "username")]
    pub email: String,

    /// Read account password from stdin instead of a hidden interactive prompt.
    #[arg(long, default_value_t = false)]
    pub password_stdin: bool,
}

/// Arguments for `veil login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Account email address or username.
    #[arg(long, alias = "username")]
    pub email: String,

    /// Read account password from stdin instead of a hidden interactive prompt.
    #[arg(long, default_value_t = false)]
    pub password_stdin: bool,

    /// Read TOTP verification code from stdin when TOTP MFA is enrolled on the account.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil totp`.
#[derive(Debug, Args)]
pub struct TotpArgs {
    /// TOTP MFA subcommand to execute.
    #[command(subcommand)]
    pub command: TotpCommand,
}

/// Subcommands under `veil totp`.
#[derive(Debug, Subcommand)]
pub enum TotpCommand {
    /// Initiate TOTP MFA enrollment (requires current password) and display the one-time provisioning URI/secret.
    Enroll(TotpEnrollArgs),

    /// Confirm pending TOTP MFA enrollment with a live 6-digit authenticator code.
    Confirm(TotpCodeArgs),

    /// Verify a live 6-digit TOTP code to obtain/refresh a fresh step-up assertion.
    Verify(TotpCodeArgs),
}

/// Arguments for `veil totp enroll`.
#[derive(Debug, Args)]
pub struct TotpEnrollArgs {
    /// Read current account password from stdin instead of a hidden interactive prompt.
    #[arg(long, default_value_t = false)]
    pub password_stdin: bool,
}

/// Arguments for `veil totp confirm` and `veil totp verify`.
///
/// Redacts `code` in `Debug` output and zeroizes it on drop.
#[derive(Args)]
pub struct TotpCodeArgs {
    /// Live 6-digit TOTP verification code (prefer `--code-stdin` or interactive prompt to avoid shell history).
    #[arg(long, conflicts_with = "code_stdin")]
    pub code: Option<String>,

    /// Read the 6-digit TOTP verification code from stdin instead of an interactive prompt.
    #[arg(
        long,
        alias = "totp-stdin",
        conflicts_with = "code",
        default_value_t = false
    )]
    pub code_stdin: bool,
}

impl fmt::Debug for TotpCodeArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCodeArgs")
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field("code_stdin", &self.code_stdin)
            .finish()
    }
}

impl Drop for TotpCodeArgs {
    fn drop(&mut self) {
        if let Some(code) = self.code.as_mut() {
            code.zeroize();
        }
    }
}

/// Arguments for `veil identity`.
#[derive(Debug, Args)]
pub struct IdentityArgs {
    /// Account root identity subcommand to execute.
    #[command(subcommand)]
    pub command: IdentityCommand,
}

/// Subcommands under `veil identity`.
#[derive(Debug, Subcommand)]
pub enum IdentityCommand {
    /// Initialize account root signing keypair (`RSK_u`/`RPK_u`), genesis device roster, and one-time offline Recovery Key.
    Init(IdentityInitArgs),

    /// Display the authenticated account's verified root identity, SHA-256 fingerprint, SAS, and signed device roster.
    Show(IdentityShowArgs),

    /// Explicitly pin a peer's (or own) root public key after out-of-band fingerprint verification.
    Pin(IdentityPinArgs),

    /// Recover `RSK_u` from an offline Bech32m Recovery Key (`veilrec1...`), optionally activating a new device.
    Recover(IdentityRecoverArgs),
}

/// Arguments for `veil identity init`.
#[derive(Debug, Args)]
pub struct IdentityInitArgs {
    /// Override the active local v3 device identifier used to authenticate `POST /v1/identity/root`.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read the new account root keystore passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, default_value_t = false)]
    pub root_passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before registering root identity.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,

    /// Explicitly approve a pre-existing remote active device during genesis root init by out-of-band
    /// pairing SAS (`<DEVICE_ID>:<SAS>`), repeatable. Remote active devices without a verified local
    /// keystore are rejected fail-closed unless explicitly approved here.
    #[arg(long = "approve-remote-device", value_name = "DEVICE_ID:SAS")]
    pub approve_remote_device: Vec<String>,
}

/// Arguments for `veil identity show`.
#[derive(Debug, Args)]
pub struct IdentityShowArgs {}

/// Arguments for `veil identity pin`.
#[derive(Debug, Args)]
pub struct IdentityPinArgs {
    /// Target user identifier to pin.
    #[arg(long)]
    pub user_id: String,

    /// Expected 64-character hex SHA-256 fingerprint of the target user's `RPK_u` verified out-of-band.
    #[arg(long)]
    pub root_fingerprint: String,

    /// Optional workspace scope for online cross-user directory lookup.
    #[arg(long)]
    pub workspace_id: Option<String>,

    /// Optional Base64-encoded 32-byte `RPK_u` for offline out-of-band pre-invite pinning.
    #[arg(long)]
    pub root_public_key_b64: Option<String>,

    /// Override the active local device identifier for online cross-user lookup.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin (when online cross-user lookup requires `DPoP`).
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin when online cross-user lookup requires step-up.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil identity recover`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct IdentityRecoverArgs {
    /// Optional newly enrolled `pending_approval` device identifier to activate during recovery
    /// (atomically revoking all lost active devices on single-device-loss recovery).
    #[arg(long)]
    pub activate_device: Option<String>,

    /// Overwrite an existing local encrypted root keystore if present.
    #[arg(long, default_value_t = false)]
    pub force: bool,

    /// Read the offline Bech32m Recovery Key (`veilrec1...`) from stdin instead of a hidden prompt.
    #[arg(long, default_value_t = false)]
    pub recovery_key_stdin: bool,

    /// Read the local device keystore passphrase from stdin (required when `--activate-device` is set).
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read the new account root keystore passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, default_value_t = false)]
    pub root_passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin when `--activate-device` requires step-up.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil device`.
#[derive(Debug, Args)]
pub struct DeviceArgs {
    /// Device management subcommand to execute.
    #[command(subcommand)]
    pub command: DeviceCommand,
}

/// Subcommands under `veil device`.
#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Generate an X25519/PQ keypair, enroll ONLY the public key, and seal the private key locally.
    Enroll(DeviceEnrollArgs),

    /// Initialize Epic `#124` out-of-band device pairing (enroll `pending_approval` if needed and display SAS/digest).
    PairInit(DevicePairInitArgs),

    /// Approve a `pending_approval` device after verifying its `#124` SAS/digest and signing the next `DeviceRosterStatement`.
    PairApprove(DevicePairApproveArgs),

    /// List device public keys registered for the active account.
    List,

    /// Revoke an enrolled device key on the Orchestration Server (requires TOTP step-up).
    Revoke(DeviceRevokeArgs),
}

/// Arguments for `veil device enroll`.
#[derive(Debug, Args)]
pub struct DeviceEnrollArgs {
    /// Opaque device identifier (letters, digits, `-`, `_`, 1..=128 chars).
    #[arg(long)]
    pub device_id: String,

    /// Optional human-readable non-secret label for this device.
    #[arg(long)]
    pub label: Option<String>,

    /// Enroll a legacy classical `x25519` (`version: 1`) device instead of the default
    /// Post-Quantum Hybrid `x25519-mlkem768` (`version: 2`) keystore (for legacy interop testing only;
    /// rejected when the server enforces `VEIL_REQUIRE_PQ_HYBRID_KEM=true`).
    #[arg(long, default_value_t = false)]
    pub classical_only: bool,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before enrolling.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil device pair-init`.
#[derive(Debug, Args)]
pub struct DevicePairInitArgs {
    /// Opaque device identifier to enroll/pair.
    #[arg(long)]
    pub device_id: String,

    /// Optional human-readable non-secret label for this device.
    #[arg(long)]
    pub label: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before enrolling.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil device pair-approve`.
#[derive(Debug, Args)]
pub struct DevicePairApproveArgs {
    /// Pending device identifier to approve into the signed device roster.
    #[arg(long)]
    pub device_id: String,

    /// 8×4 Base32 Epic `#124` pairing SAS verified out-of-band on the new device.
    #[arg(long)]
    pub sas: Option<String>,

    /// 64-character hex Epic `#124` pairing digest (QR payload) verified out-of-band.
    #[arg(long)]
    pub pairing_digest: Option<String>,

    /// Override the active local caller device identifier used to sign the `DPoP` request proof.
    #[arg(long)]
    pub caller_device_id: Option<String>,

    /// Read the local caller device keystore passphrase from stdin instead of a hidden prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read the local account root keystore passphrase from stdin instead of a hidden prompt.
    #[arg(long, default_value_t = false)]
    pub root_passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before approving.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil device revoke`.
#[derive(Debug, Args)]
pub struct DeviceRevokeArgs {
    /// Opaque device identifier to revoke.
    #[arg(long)]
    pub device_id: String,

    /// Optional active local caller device identifier used to sign the `DPoP` request proof
    /// (defaults to `session.active_device_id`, falling back to `--device-id`).
    #[arg(long)]
    pub caller_device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin (when caller keystore is v3 `DPoP`).
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before revoking.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,

    /// Read the account root keystore passphrase from stdin (required when revoking own device on a
    /// signed-roster account via `POST /v1/identity/roster`).
    #[arg(long, default_value_t = false)]
    pub root_passphrase_stdin: bool,
}

/// Arguments for `veil workspace`.
#[derive(Debug, Args)]
pub struct WorkspaceArgs {
    /// Workspace subcommand to execute.
    #[command(subcommand)]
    pub command: WorkspaceCommand,
}

/// Subcommands under `veil workspace`.
#[derive(Debug, Subcommand)]
pub enum WorkspaceCommand {
    /// Create a new opaque workspace, wrap WKEK, initialize encrypted manifest, and mount locally.
    Create(WorkspaceCreateArgs),

    /// Mount an existing authorized opaque workspace in the configured storage backend.
    Mount(WorkspaceMountArgs),

    /// Display workspace WKEK epoch status (`active`/`stale`), version, PQ posture, and optional manifest revision.
    Status(WorkspaceStatusArgs),

    /// Onboard a teammate to a workspace with O(1) WKEK wrapping (one wrap per active device).
    AddMember(WorkspaceAddMemberArgs),

    /// Wrap the active WKEK for a newly enrolled device (O(1), idempotent).
    AddDevice(WorkspaceAddDeviceArgs),

    /// Rotate the workspace key (WKEK v -> v+1), optionally revoking removed members first,
    /// preserving the encrypted historical WKEK chain for remaining teammates.
    #[command(alias = "remove-member")]
    RotateWkek(WorkspaceRotateWkekArgs),

    /// Eagerly rotate all team-pool document DEKs under the workspace's latest WKEK
    /// (skipping `--restricted` per-device documents).
    RotateAll(WorkspaceRotateAllArgs),
}

/// Arguments for `veil workspace create`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct WorkspaceCreateArgs {
    /// Client-side plaintext display name stored strictly inside the encrypted `WorkspaceManifest`.
    #[arg(long)]
    pub name: String,

    /// Optional pre-allocated opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    #[arg(long)]
    pub workspace_id: Option<String>,

    /// AEAD cipher suite used to seal the workspace manifest (`aes256gcm` or `chacha20poly1305`).
    #[arg(long, value_enum, default_value_t = CliCipherSuite::Aes256Gcm)]
    pub cipher: CliCipherSuite,

    /// Fail closed if any target recipient device is classical-only (`x25519`) instead of
    /// Post-Quantum Hybrid (`x25519-mlkem768`).
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin (required for v3 `DPoP` keystores).
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read the local account root keystore passphrase from stdin when signing genesis workspace authority.
    #[arg(long, default_value_t = false)]
    pub root_passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil workspace mount`.
#[derive(Debug, Args)]
pub struct WorkspaceMountArgs {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`) to mount.
    #[arg(long)]
    pub workspace_id: String,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin if syncing pending envelopes with a v3 keystore.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion if syncing pending envelopes.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil workspace status`.
#[derive(Debug, Args)]
pub struct WorkspaceStatusArgs {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    #[arg(long)]
    pub workspace_id: String,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local device keystore passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil workspace add-member`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct WorkspaceAddMemberArgs {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    #[arg(long)]
    pub workspace_id: String,

    /// Target user identifier to onboard into the workspace.
    #[arg(long)]
    pub user_id: String,

    /// Optional workspace RBAC role to assign (`viewer`, `editor`, `admin`, or `owner`).
    #[arg(long)]
    pub role: Option<String>,

    /// Fail closed if any target recipient device is classical-only (`x25519`) instead of
    /// Post-Quantum Hybrid (`x25519-mlkem768`).
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Optional Base64-encoded 32-byte Ed25519 root public key (`RPK_u`) of the new member
    /// for signed workspace authority onboarding (when not already pinned in `IdentityPinStore`).
    #[arg(long)]
    pub member_root_pk: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read the local account root keystore passphrase from stdin when signing updated workspace authority.
    #[arg(long, default_value_t = false)]
    pub root_passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil workspace add-device`.
#[derive(Debug, Args)]
pub struct WorkspaceAddDeviceArgs {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    #[arg(long)]
    pub workspace_id: String,

    /// Optional target user identifier (defaults to the authenticated caller's own account).
    #[arg(long)]
    pub user_id: Option<String>,

    /// Optional specific active device identifier to wrap WKEK for (wraps all active devices if omitted).
    #[arg(long)]
    pub target_device_id: Option<String>,

    /// Fail closed if any target recipient device is classical-only (`x25519`) instead of
    /// Post-Quantum Hybrid (`x25519-mlkem768`).
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Override the active local device identifier used to unwrap the current WKEK.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil workspace rotate-wkek` (alias `remove-member`).
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct WorkspaceRotateWkekArgs {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    #[arg(long)]
    pub workspace_id: String,

    /// Optional user identifier(s) to revoke from the workspace before rotating WKEK.
    #[arg(long = "remove-member")]
    pub remove_member: Vec<String>,

    /// Optional AEAD cipher suite override for the rotated workspace manifest (defaults to existing suite).
    #[arg(long, value_enum)]
    pub cipher: Option<CliCipherSuite>,

    /// Fail closed if any remaining target recipient device is classical-only (`x25519`)
    /// instead of Post-Quantum Hybrid (`x25519-mlkem768`).
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Explicitly confirm rotation of a stale WKEK epoch signed by a device that has since been
    /// revoked (ADR-005 §3.2.3 Path B; `key_chain` continuity is ALWAYS verified regardless).
    #[arg(long, default_value_t = false)]
    pub confirm_revoked_signer: bool,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read the local account root keystore passphrase from stdin when signing member-removal authority.
    #[arg(long, default_value_t = false)]
    pub root_passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil workspace rotate-all`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct WorkspaceRotateAllArgs {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    #[arg(long)]
    pub workspace_id: String,

    /// Rotate ALL team-pool documents even if they are already wrapped under the latest `wk_version`.
    #[arg(long, default_value_t = false)]
    pub force: bool,

    /// Optional AEAD cipher suite override for rotated documents (defaults to each document's existing suite).
    #[arg(long, value_enum)]
    pub cipher: Option<CliCipherSuite>,

    /// Fail closed unless the workspace's active WKEK and active member device fleet are
    /// Post-Quantum Hybrid (`x25519-mlkem768`) with zero legacy classical devices/envelopes.
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil encrypt` (alias `upload`).
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct EncryptArgs {
    /// Opaque workspace identifier owning this document.
    #[arg(long)]
    pub workspace_id: String,

    /// Path to the local plaintext input file to encrypt.
    #[arg(long)]
    pub input: PathBuf,

    /// Client-side normalized virtual path stored strictly inside AEAD-encrypted metadata (e.g. `/Finance/Q4.xlsx`).
    #[arg(long)]
    pub virtual_path: String,

    /// Optional explicit opaque resource identifier (defaults to fresh `res_<uuid-v4>`).
    #[arg(long)]
    pub resource_id: Option<String>,

    /// AEAD cipher suite used for document metadata and streaming payload encryption.
    #[arg(long, value_enum, default_value_t = CliCipherSuite::Aes256Gcm)]
    pub cipher: CliCipherSuite,

    /// Optional client-side MIME rendering hint (inferred from extension if omitted; never sent in plaintext).
    #[arg(long)]
    pub mime_type: Option<String>,

    /// Optional opaque ABAC classification tag(s) attached to the resource on `veil-server`.
    #[arg(long = "tag")]
    pub tags: Vec<String>,

    /// Opt out of team-pool `WKEK -> DEK` wrapping and use direct per-device asymmetric envelopes
    /// so general workspace members holding `WKEK` cannot unwrap this document.
    #[arg(long, default_value_t = false)]
    pub restricted: bool,

    /// Fail closed if any `--restricted` recipient device is classical-only (`x25519`), or
    /// (for team-pool uploads) if the unlocked workspace WKEK envelope is not Post-Quantum Hybrid.
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Optional additional authorized recipient user ID(s) whose active device keys should also receive
    /// per-device wrapped DEKs (requires `--restricted`).
    #[arg(long = "recipient-user")]
    pub recipient_user: Vec<String>,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Opaque workspace identifier to inspect.
    #[arg(long)]
    pub workspace_id: String,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil open`.
#[derive(Debug, Args)]
pub struct OpenArgs {
    /// Opaque workspace identifier owning the document.
    #[arg(long)]
    pub workspace_id: String,

    /// Opaque resource identifier to retrieve and decrypt.
    #[arg(long)]
    pub resource_id: String,

    /// Decrypt strictly in memory and display verified metadata/summary without writing to disk.
    #[arg(long, conflicts_with = "output", default_value_t = false)]
    pub inspect_only: bool,

    /// Optional local destination path outside the Nextcloud sync root (permitted ONLY under `editable` capability).
    #[arg(long, conflicts_with = "inspect_only")]
    pub output: Option<PathBuf>,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil update`.
#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Opaque workspace identifier owning the document.
    #[arg(long)]
    pub workspace_id: String,

    /// Opaque resource identifier to re-encrypt with rotated DEK and fresh nonces.
    #[arg(long)]
    pub resource_id: String,

    /// Path to the updated local plaintext input file.
    #[arg(long)]
    pub input: PathBuf,

    /// Optional AEAD cipher suite override for the rotated revision (defaults to existing suite).
    #[arg(long, value_enum)]
    pub cipher: Option<CliCipherSuite>,

    /// Fail closed if any recipient device is classical-only (`x25519`), or (for team-pool docs)
    /// if the workspace WKEK envelope is not Post-Quantum Hybrid.
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Optional additional authorized recipient user ID(s) whose active devices should receive rotated envelopes.
    #[arg(long = "recipient-user")]
    pub recipient_user: Vec<String>,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil share`.
#[derive(Debug, Args)]
pub struct ShareArgs {
    /// Opaque workspace identifier owning the resource.
    #[arg(long)]
    pub workspace_id: String,

    /// Opaque resource identifier to share with `recipient_user`.
    #[arg(long)]
    pub resource_id: String,

    /// Target authorized recipient Veil user identifier.
    #[arg(long)]
    pub recipient_user: String,

    /// Fail closed if any target recipient device is classical-only (`x25519`) instead of
    /// Post-Quantum Hybrid (`x25519-mlkem768`).
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,

    /// Override the active local device identifier.
    #[arg(long)]
    pub device_id: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

#[derive(Serialize)]
struct StatusJsonOutput {
    cli_version: &'static str,
    core_version: &'static str,
    envelope_format_version: u16,
    cipher_suites: [&'static str; 2],
    key_wrap_algorithms: [&'static str; 4],
    server_url: String,
    storage_backend: String,
    nextcloud_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    nextcloud_root: Option<String>,
    nextcloud_sync_dir: Option<String>,
}

/// Sanitizes an endpoint URL for display/logging by validating an `http`/`https`
/// hierarchical URL with a host and stripping any embedded userinfo, query parameters,
/// and fragments so secrets can never leak into stdout or diagnostics.
#[must_use]
pub(crate) fn sanitize_url_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return "<invalid URL>".to_owned();
    }
    let Ok(mut url) = reqwest::Url::parse(trimmed) else {
        return "<invalid URL>".to_owned();
    };
    if !matches!(url.scheme(), "http" | "https")
        || url.cannot_be_a_base()
        || url.host().is_none()
        || url.set_username("").is_err()
        || url.set_password(None).is_err()
    {
        return "<invalid URL>".to_owned();
    }
    url.set_query(None);
    url.set_fragment(None);
    if url.path().contains('@') {
        return "<invalid URL>".to_owned();
    }
    let rendered = url.to_string();
    if url.path() == "/" && !trimmed.ends_with('/') {
        rendered.trim_end_matches('/').to_owned()
    } else {
        rendered
    }
}

fn validate_no_control_chars(label: &str, value: &str) -> Result<(), CliError> {
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(CliError::Config(format!(
            "{label} contains forbidden control characters"
        )));
    }
    Ok(())
}

fn validate_os_path_no_control_bytes(label: &str, raw_os: &OsStr) -> Result<(), CliError> {
    if raw_os.as_encoded_bytes().iter().any(u8::is_ascii_control) {
        return Err(CliError::Config(format!(
            "{label} contains forbidden control characters"
        )));
    }
    Ok(())
}

fn optional_env_no_control<F>(env_lookup: &F, key: &str) -> Result<Option<String>, CliError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let Some(raw_os) = env_lookup(key) else {
        return Ok(None);
    };
    let raw = raw_os
        .into_string()
        .map_err(|_| CliError::Config(format!("{key} must be valid UTF-8")))?;
    validate_no_control_chars(key, &raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_owned()))
}

fn optional_path_env<F>(env_lookup: &F, key: &str) -> Result<Option<PathBuf>, CliError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let Some(raw_os) = env_lookup(key) else {
        return Ok(None);
    };
    if raw_os.is_empty() {
        return Ok(None);
    }
    validate_os_path_no_control_bytes(key, &raw_os)?;
    if let Some(s) = raw_os.to_str()
        && s.trim().is_empty()
    {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(raw_os)))
}

fn optional_env_bool<F>(env_lookup: &F, key: &str) -> Result<Option<bool>, CliError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let Some(raw) = optional_env_no_control(env_lookup, key)? else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(Some(true)),
        "false" | "0" | "no" | "off" => Ok(Some(false)),
        _ => Err(CliError::Config(format!(
            "{key} must be a boolean (`true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`)"
        ))),
    }
}

fn optional_secret_app_password_env<F>(
    env_lookup: &F,
    key: &str,
) -> Result<Option<SecretString>, CliError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let Some(raw_os) = env_lookup(key) else {
        return Ok(None);
    };
    let mut raw = Zeroizing::new(
        raw_os
            .into_string()
            .map_err(|_| CliError::Config(format!("{key} must be valid UTF-8")))?,
    );
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(CliError::Config(format!(
            "{key} must not contain control characters"
        )));
    }
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.trim().is_empty() {
        return Err(CliError::Config(format!(
            "{key} must not be whitespace-only"
        )));
    }
    Ok(Some(SecretString::new(std::mem::take(&mut *raw))))
}

fn optional_bearer_token_env<F>(env_lookup: &F, key: &str) -> Result<Option<BearerToken>, CliError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let Some(raw_os) = env_lookup(key) else {
        return Ok(None);
    };
    let mut raw = Zeroizing::new(
        raw_os
            .into_string()
            .map_err(|_| CliError::Config(format!("{key} must be valid UTF-8")))?,
    );
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(CliError::Config(format!(
            "{key} must not contain control characters"
        )));
    }
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.trim().is_empty() {
        return Err(CliError::Config(format!(
            "{key} must not be whitespace-only"
        )));
    }
    let token = BearerToken::new(std::mem::take(&mut *raw)).map_err(|_| {
        CliError::Config(format!(
            "{key} must be a non-empty printable ASCII token without control or whitespace characters"
        ))
    })?;
    Ok(Some(token))
}

fn load_custom_ca_pem(path: &Path) -> Result<Vec<u8>, CliError> {
    let pem_bytes = std::fs::read(path).map_err(|err| {
        CliError::Config(format!(
            "failed to read VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH: {err}"
        ))
    })?;
    let pem_str = std::str::from_utf8(&pem_bytes).map_err(|_| {
        CliError::Config(
            "invalid VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH: custom CA bundle must be valid UTF-8 PEM"
                .to_owned(),
        )
    })?;
    let begin_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let has_valid_block = pem_str
        .find(begin_marker)
        .is_some_and(|start| pem_str[start + begin_marker.len()..].contains(end_marker));
    if !has_valid_block {
        return Err(CliError::Config(format!(
            "invalid VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH: missing PEM certificate markers (`{begin_marker}` / `{end_marker}`)"
        )));
    }
    Ok(pem_bytes)
}

fn parse_storage_backend_kind(raw: &str) -> Result<CliStorageBackendKind, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "nextcloud" => Ok(CliStorageBackendKind::Nextcloud),
        "nextcloud-local" | "nextcloud_local" => Ok(CliStorageBackendKind::NextcloudLocal),
        _ => Err(CliError::Config(
            "unsupported VEIL_STORAGE_BACKEND; supported values: nextcloud, nextcloud-local"
                .to_owned(),
        )),
    }
}

/// Returns `true` for subcommands that strictly require a configured blind storage backend
/// (excluding best-effort `Commands::Share`, which succeeds even when storage is unconfigured).
fn command_requires_storage(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Workspace(WorkspaceArgs {
            command: WorkspaceCommand::Create(_)
                | WorkspaceCommand::Mount(_)
                | WorkspaceCommand::RotateWkek(_)
                | WorkspaceCommand::RotateAll(_),
        }) | Commands::Encrypt(_)
            | Commands::List(_)
            | Commands::Open(_)
            | Commands::Update(_)
    )
}

fn command_may_use_storage(command: &Commands) -> bool {
    command_requires_storage(command)
        || matches!(
            command,
            Commands::Share(_)
                | Commands::Workspace(WorkspaceArgs {
                    command: WorkspaceCommand::Status(_),
                })
        )
}

struct ResolvedStoragePlan {
    storage: CliStorageConfig,
    status_backend: &'static str,
    status_nextcloud_url: String,
    status_nextcloud_root: Option<String>,
    status_sync_root: Option<PathBuf>,
}

#[allow(clippy::too_many_lines)]
fn resolve_storage_plan<'p, 's, 'w, F>(
    cli: &Cli,
    env_lookup: &F,
    env_cfg: &ClientEnvironmentConfig,
    prompt_secret: Option<(&'p mut (dyn SecretInput + 's), &'p mut (dyn io::Write + 'w))>,
) -> Result<ResolvedStoragePlan, CliError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let explicit_backend = match cli.storage_backend {
        Some(kind) => Some(kind),
        None => optional_env_no_control(env_lookup, "VEIL_STORAGE_BACKEND")?
            .as_deref()
            .map(parse_storage_backend_kind)
            .transpose()?,
    };

    let nextcloud_url = match cli.nextcloud_url.as_deref() {
        Some(raw) => {
            validate_no_control_chars("--nextcloud-url", raw)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CliError::Config(
                    "--nextcloud-url must not be empty".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => optional_env_no_control(env_lookup, "VEIL_NEXTCLOUD_URL")?,
    };

    let nextcloud_user = match cli.nextcloud_user.as_deref() {
        Some(raw) => {
            validate_no_control_chars("--nextcloud-user", raw)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CliError::Config(
                    "--nextcloud-user must not be empty".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => optional_env_no_control(env_lookup, "VEIL_NEXTCLOUD_USER")?,
    };

    let nextcloud_root = match cli.nextcloud_root.as_deref() {
        Some(raw) => {
            validate_no_control_chars("--nextcloud-root", raw)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CliError::Config(
                    "--nextcloud-root must not be empty".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => optional_env_no_control(env_lookup, "VEIL_NEXTCLOUD_ROOT_PATH")?,
    };

    let env_allow_insecure = optional_env_bool(env_lookup, "VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP")?;
    let allow_insecure_http =
        cli.nextcloud_allow_insecure_http || env_allow_insecure.unwrap_or(false);

    let nextcloud_custom_ca_pem_path = match &cli.nextcloud_custom_ca_pem_path {
        Some(path) => {
            validate_os_path_no_control_bytes("--nextcloud-custom-ca-pem-path", path.as_os_str())?;
            if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
                return Err(CliError::Config(
                    "--nextcloud-custom-ca-pem-path must not be empty".to_owned(),
                ));
            }
            Some(path.clone())
        }
        None => optional_path_env(env_lookup, "VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH")?,
    };

    let app_password = optional_secret_app_password_env(env_lookup, "VEIL_NEXTCLOUD_APP_PASSWORD")?;
    let bearer_token = optional_bearer_token_env(env_lookup, "VEIL_NEXTCLOUD_BEARER_TOKEN")?;

    let cli_sync_root = match &cli.sync_root {
        Some(path) => {
            validate_os_path_no_control_bytes("--sync-root", path.as_os_str())?;
            Some(path.clone())
        }
        None => None,
    };
    let env_sync_root = match optional_path_env(env_lookup, "VEIL_SYNC_ROOT")? {
        Some(path) => Some(path),
        None => optional_path_env(env_lookup, "VEIL_NEXTCLOUD_SYNC_DIR")?,
    };

    if app_password.is_some() && bearer_token.is_some() {
        return Err(CliError::Config(
            "VEIL_NEXTCLOUD_APP_PASSWORD and VEIL_NEXTCLOUD_BEARER_TOKEN are mutually exclusive; configure only one"
                .to_owned(),
        ));
    }
    if cli.nextcloud_password_stdin && bearer_token.is_some() {
        return Err(CliError::Config(
            "--nextcloud-password-stdin cannot be combined with VEIL_NEXTCLOUD_BEARER_TOKEN"
                .to_owned(),
        ));
    }
    if cli.nextcloud_password_stdin && app_password.is_some() {
        return Err(CliError::Config(
            "--nextcloud-password-stdin cannot be combined with VEIL_NEXTCLOUD_APP_PASSWORD"
                .to_owned(),
        ));
    }

    // Explicit CLI WebDAV flags or WebDAV-specific env vars opt into direct WebDAV;
    // ambient `VEIL_NEXTCLOUD_URL` alone or `VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=false`
    // does not activate direct WebDAV mode.
    let has_webdav_settings = cli.nextcloud_url.is_some()
        || cli.nextcloud_user.is_some()
        || cli.nextcloud_root.is_some()
        || cli.nextcloud_password_stdin
        || allow_insecure_http
        || nextcloud_user.is_some()
        || nextcloud_root.is_some()
        || nextcloud_custom_ca_pem_path.is_some()
        || app_password.is_some()
        || bearer_token.is_some();

    let require_storage = command_requires_storage(&cli.command);
    let default_status_url = sanitize_url_for_display(&env_cfg.nextcloud_url);

    match explicit_backend {
        Some(CliStorageBackendKind::NextcloudLocal) => {
            if has_webdav_settings {
                return Err(CliError::Config(
                    "cannot combine --storage-backend nextcloud-local with direct Nextcloud WebDAV options (--nextcloud-url, --nextcloud-user, --nextcloud-root, --nextcloud-allow-insecure-http, --nextcloud-custom-ca-pem-path, --nextcloud-password-stdin, or VEIL_NEXTCLOUD_* credentials)"
                        .to_owned(),
                ));
            }
            match cli_sync_root.or(env_sync_root) {
                Some(path) => Ok(ResolvedStoragePlan {
                    storage: CliStorageConfig::NextcloudLocal {
                        sync_root: path.clone(),
                    },
                    status_backend: "nextcloud-local",
                    status_nextcloud_url: default_status_url,
                    status_nextcloud_root: None,
                    status_sync_root: Some(path),
                }),
                None if require_storage => Err(CliError::Config(
                    "storage backend `nextcloud-local` requires --sync-root <PATH> or VEIL_SYNC_ROOT / VEIL_NEXTCLOUD_SYNC_DIR"
                        .to_owned(),
                )),
                None => Ok(ResolvedStoragePlan {
                    storage: CliStorageConfig::Unconfigured,
                    status_backend: "nextcloud-local",
                    status_nextcloud_url: default_status_url,
                    status_nextcloud_root: None,
                    status_sync_root: None,
                }),
            }
        }
        Some(CliStorageBackendKind::Nextcloud) => {
            if cli_sync_root.is_some() {
                return Err(CliError::Config(
                    "cannot combine --storage-backend nextcloud with --sync-root; pass --storage-backend nextcloud-local for local folder sync or omit --sync-root for direct Nextcloud WebDAV"
                        .to_owned(),
                ));
            }
            resolve_direct_webdav_plan(
                cli,
                nextcloud_url,
                nextcloud_user,
                nextcloud_root,
                allow_insecure_http,
                nextcloud_custom_ca_pem_path.as_deref(),
                app_password,
                bearer_token,
                require_storage,
                default_status_url,
                prompt_secret,
            )
        }
        None if has_webdav_settings => {
            if cli_sync_root.is_some() {
                return Err(CliError::Config(
                    "cannot combine direct Nextcloud WebDAV options with --sync-root; pass --storage-backend nextcloud-local for local folder sync or omit --sync-root for direct Nextcloud WebDAV"
                        .to_owned(),
                ));
            }
            resolve_direct_webdav_plan(
                cli,
                nextcloud_url,
                nextcloud_user,
                nextcloud_root,
                allow_insecure_http,
                nextcloud_custom_ca_pem_path.as_deref(),
                app_password,
                bearer_token,
                require_storage,
                default_status_url,
                prompt_secret,
            )
        }
        None => match cli_sync_root {
            // Explicit `--sync-root` CLI flag opts into `nextcloud-local`, while ambient
            // `VEIL_SYNC_ROOT` / `VEIL_NEXTCLOUD_SYNC_DIR` requires explicit
            // `--storage-backend nextcloud-local` / `VEIL_STORAGE_BACKEND=nextcloud-local`
            // (matching `veil-desktop` and README.md).
            Some(path) => Ok(ResolvedStoragePlan {
                storage: CliStorageConfig::NextcloudLocal {
                    sync_root: path.clone(),
                },
                status_backend: "nextcloud-local",
                status_nextcloud_url: default_status_url,
                status_nextcloud_root: None,
                status_sync_root: Some(path),
            }),
            None if require_storage => Err(CliError::Config(
                "storage backend not configured; configure direct Nextcloud HTTPS \
                 (--nextcloud-url and --nextcloud-user with VEIL_NEXTCLOUD_APP_PASSWORD, \
                 VEIL_NEXTCLOUD_BEARER_TOKEN, or --nextcloud-password-stdin) or pass \
                 --storage-backend nextcloud-local with --sync-root <PATH> / VEIL_SYNC_ROOT \
                 for local folder sync"
                    .to_owned(),
            )),
            None => Ok(ResolvedStoragePlan {
                storage: CliStorageConfig::Unconfigured,
                status_backend: "unconfigured",
                status_nextcloud_url: default_status_url,
                status_nextcloud_root: None,
                status_sync_root: None,
            }),
        },
    }
}

fn validate_webdav_preflight(
    url: &str,
    user: &str,
    effective_root: &str,
    allow_insecure_http: bool,
    custom_ca_pem: Option<&[u8]>,
) -> Result<(), CliError> {
    let mut preflight_cfg =
        NextcloudWebDavConfig::with_app_password(url, user, "validation-placeholder")
            .with_root_path(effective_root)
            .with_allow_insecure_http(allow_insecure_http);
    if let Some(pem) = custom_ca_pem {
        preflight_cfg = preflight_cfg.with_custom_ca_pem(pem.to_vec());
    }
    preflight_cfg.validate()?;
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn resolve_direct_webdav_plan<'p, 's, 'w>(
    cli: &Cli,
    nextcloud_url: Option<String>,
    nextcloud_user: Option<String>,
    nextcloud_root: Option<String>,
    allow_insecure_http: bool,
    nextcloud_custom_ca_pem_path: Option<&Path>,
    app_password: Option<SecretString>,
    bearer_token: Option<BearerToken>,
    require_storage: bool,
    default_status_url: String,
    prompt_secret: Option<(&'p mut (dyn SecretInput + 's), &'p mut (dyn io::Write + 'w))>,
) -> Result<ResolvedStoragePlan, CliError> {
    let effective_root = nextcloud_root.unwrap_or_else(|| NEXTCLOUD_VEIL_ROOT_DIR.to_owned());
    let custom_ca_pem = nextcloud_custom_ca_pem_path
        .map(load_custom_ca_pem)
        .transpose()?;

    if !require_storage {
        let sanitized_url = nextcloud_url
            .as_deref()
            .map_or(default_status_url, sanitize_url_for_display);
        if let (Some(url), Some(user)) = (nextcloud_url, nextcloud_user) {
            let maybe_auth = match (app_password, bearer_token) {
                (Some(pw), None) => Some(NextcloudWebDavAuth::app_password(pw)),
                (None, Some(tok)) => Some(NextcloudWebDavAuth::bearer_token(tok)),
                (None, None) if cli.nextcloud_password_stdin => {
                    if let Some((input, stderr)) = prompt_secret {
                        // Validate URL transport policy (HTTPS-only / loopback-only HTTP),
                        // username, root path, and custom CA PEM BEFORE reading stdin so
                        // insecure endpoints fail closed without consuming credentials.
                        validate_webdav_preflight(
                            &url,
                            &user,
                            &effective_root,
                            allow_insecure_http,
                            custom_ca_pem.as_deref(),
                        )?;
                        let mut secret =
                            input.read_secret("Nextcloud app password: ", true, stderr)?;
                        let raw = secret.expose_secret();
                        if raw.is_empty()
                            || raw.trim().is_empty()
                            || raw.bytes().any(|b| b.is_ascii_control())
                        {
                            secret.purge();
                            return Err(CliError::Config(
                                "Nextcloud app password must be non-empty, not whitespace-only, and must not contain control characters"
                                    .to_owned(),
                            ));
                        }
                        let app_pw = SecretString::new(raw.to_owned());
                        secret.purge();
                        Some(NextcloudWebDavAuth::app_password(app_pw))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(auth) = maybe_auth {
                let mut cfg = NextcloudWebDavConfig::new(url, user, auth)
                    .with_root_path(effective_root.clone())
                    .with_allow_insecure_http(allow_insecure_http);
                if let Some(pem) = custom_ca_pem {
                    cfg = cfg.with_custom_ca_pem(pem);
                }
                cfg.validate()?;
                return Ok(ResolvedStoragePlan {
                    status_nextcloud_url: sanitize_url_for_display(&cfg.base_url),
                    status_nextcloud_root: Some(cfg.root_path.clone()),
                    storage: CliStorageConfig::NextcloudWebDav(Box::new(cfg)),
                    status_backend: "nextcloud",
                    status_sync_root: None,
                });
            }
        }
        return Ok(ResolvedStoragePlan {
            storage: CliStorageConfig::Unconfigured,
            status_backend: "nextcloud",
            status_nextcloud_url: sanitized_url,
            status_nextcloud_root: Some(effective_root),
            status_sync_root: None,
        });
    }

    let url = nextcloud_url.ok_or_else(|| {
        CliError::Config(
            "direct Nextcloud WebDAV requires --nextcloud-url <URL> or VEIL_NEXTCLOUD_URL"
                .to_owned(),
        )
    })?;
    let user = nextcloud_user.ok_or_else(|| {
        CliError::Config(
            "direct Nextcloud WebDAV requires --nextcloud-user <USER> or VEIL_NEXTCLOUD_USER"
                .to_owned(),
        )
    })?;

    // Validate URL transport policy (HTTPS-only / loopback-only HTTP), username, root path,
    // and custom CA PEM BEFORE prompting for credentials so invalid configs fail closed
    // without reading stdin.
    validate_webdav_preflight(
        &url,
        &user,
        &effective_root,
        allow_insecure_http,
        custom_ca_pem.as_deref(),
    )?;

    let auth = match (app_password, bearer_token) {
        (Some(pw), None) => NextcloudWebDavAuth::app_password(pw),
        (None, Some(tok)) => NextcloudWebDavAuth::bearer_token(tok),
        (None, None) => {
            if let Some((input, stderr)) = prompt_secret {
                let mut secret = input.read_secret(
                    "Nextcloud app password: ",
                    cli.nextcloud_password_stdin,
                    stderr,
                )?;
                let raw = secret.expose_secret();
                if raw.is_empty()
                    || raw.trim().is_empty()
                    || raw.bytes().any(|b| b.is_ascii_control())
                {
                    secret.purge();
                    return Err(CliError::Config(
                        "Nextcloud app password must be non-empty, not whitespace-only, and must not contain control characters"
                            .to_owned(),
                    ));
                }
                let app_pw = SecretString::new(raw.to_owned());
                secret.purge();
                NextcloudWebDavAuth::app_password(app_pw)
            } else {
                return Err(CliError::Config(
                    "direct Nextcloud WebDAV requires VEIL_NEXTCLOUD_APP_PASSWORD, VEIL_NEXTCLOUD_BEARER_TOKEN, or --nextcloud-password-stdin"
                        .to_owned(),
                ));
            }
        }
        (Some(_), Some(_)) => {
            return Err(CliError::Config(
                "VEIL_NEXTCLOUD_APP_PASSWORD and VEIL_NEXTCLOUD_BEARER_TOKEN are mutually exclusive; configure only one"
                    .to_owned(),
            ));
        }
    };

    let mut cfg = NextcloudWebDavConfig::new(url, user, auth)
        .with_root_path(effective_root)
        .with_allow_insecure_http(allow_insecure_http);
    if let Some(pem) = custom_ca_pem {
        cfg = cfg.with_custom_ca_pem(pem);
    }
    cfg.validate()?;

    Ok(ResolvedStoragePlan {
        status_nextcloud_url: sanitize_url_for_display(&cfg.base_url),
        status_nextcloud_root: Some(cfg.root_path.clone()),
        storage: CliStorageConfig::NextcloudWebDav(Box::new(cfg)),
        status_backend: "nextcloud",
        status_sync_root: None,
    })
}

/// Renders a human-readable status report for the current environment.
#[must_use]
pub fn render_status(config: &ClientEnvironmentConfig) -> String {
    let storage_backend = if config.nextcloud_sync_dir.is_some() {
        "nextcloud-local"
    } else {
        "unconfigured"
    };
    render_status_with_storage(config, storage_backend, None)
}

fn render_status_with_storage(
    config: &ClientEnvironmentConfig,
    storage_backend: &str,
    nextcloud_root: Option<&str>,
) -> String {
    let sync_dir = config.nextcloud_sync_dir.as_ref().map_or_else(
        || "<not configured>".to_owned(),
        |p| p.display().to_string(),
    );
    let root_display = nextcloud_root.unwrap_or("<not configured>");
    let sanitized_server_url = sanitize_url_for_display(&config.server_url);
    let sanitized_nc_url = sanitize_url_for_display(&config.nextcloud_url);

    format!(
        "veil-cli v{}\n\
         veil-core v{}\n\
         envelope format: v{}\n\
         cipher suites: {}, {}\n\
         key wrap algorithms: {}, {}, {}, {}\n\
         orchestration server: {}\n\
         storage backend: {}\n\
         nextcloud endpoint: {}\n\
         nextcloud root: {}\n\
         nextcloud sync dir: {}",
        env!("CARGO_PKG_VERSION"),
        veil_core::core_version(),
        ENVELOPE_FORMAT_VERSION,
        CipherSuite::Aes256Gcm,
        CipherSuite::ChaCha20Poly1305,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
        sanitized_server_url,
        storage_backend,
        sanitized_nc_url,
        root_display,
        sync_dir,
    )
}

/// Executes a parsed [`Cli`] command using production Argon2id parameters
/// (`KdfParams::owasp_recommended()`) and standard OS stdio.
pub async fn run_cli(cli: Cli) -> Result<(), CliError> {
    let mut input = StdioSecretInput;
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_cli_with_io(
        cli,
        KdfParams::owasp_recommended(),
        &mut input,
        &mut stdout,
        &mut stderr,
    )
    .await
}

/// Executes a parsed [`Cli`] command with injectable KDF parameters, secret input,
/// stdout, and stderr for deterministic integration testing.
pub async fn run_cli_with_io(
    cli: Cli,
    kdf_params: KdfParams,
    input: &mut dyn SecretInput,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<(), CliError> {
    run_cli_with_io_and_clock(cli, kdf_params, Arc::new(Utc::now), input, stdout, stderr).await
}

fn render_status_output(
    mut effective_cfg: ClientEnvironmentConfig,
    server_url: &str,
    plan: &ResolvedStoragePlan,
    json: bool,
    stdout: &mut dyn io::Write,
) -> Result<(), CliError> {
    effective_cfg.server_url = sanitize_url_for_display(server_url);
    effective_cfg
        .nextcloud_url
        .clone_from(&plan.status_nextcloud_url);
    effective_cfg
        .nextcloud_sync_dir
        .clone_from(&plan.status_sync_root);
    if json {
        let status_json = StatusJsonOutput {
            cli_version: env!("CARGO_PKG_VERSION"),
            core_version: veil_core::core_version(),
            envelope_format_version: ENVELOPE_FORMAT_VERSION,
            cipher_suites: [
                CipherSuite::Aes256Gcm.as_str(),
                CipherSuite::ChaCha20Poly1305.as_str(),
            ],
            key_wrap_algorithms: [
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm.as_str(),
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305.as_str(),
                KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm.as_str(),
                KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305.as_str(),
            ],
            server_url: effective_cfg.server_url,
            storage_backend: plan.status_backend.to_owned(),
            nextcloud_url: effective_cfg.nextcloud_url,
            nextcloud_root: plan.status_nextcloud_root.clone(),
            nextcloud_sync_dir: effective_cfg
                .nextcloud_sync_dir
                .map(|p| p.display().to_string()),
        };
        let encoded = serde_json::to_string_pretty(&status_json).map_err(|_| {
            CliError::Serialization("failed to format status JSON output".to_owned())
        })?;
        writeln!(stdout, "{encoded}")?;
        stdout.flush()?;
    } else {
        writeln!(
            stdout,
            "{}",
            render_status_with_storage(
                &effective_cfg,
                plan.status_backend,
                plan.status_nextcloud_root.as_deref(),
            )
        )?;
        stdout.flush()?;
    }
    Ok(())
}

/// Executes a parsed [`Cli`] command with injectable KDF parameters, clock, secret input,
/// stdout, and stderr for deterministic time-sensitive integration testing.
pub async fn run_cli_with_io_and_clock(
    cli: Cli,
    kdf_params: KdfParams,
    clock: CliClock,
    input: &mut dyn SecretInput,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<(), CliError> {
    run_cli_with_io_clock_and_env(cli, kdf_params, clock, input, stdout, stderr, |k| {
        std::env::var_os(k)
    })
    .await
}

/// Executes a parsed [`Cli`] command with injectable KDF parameters, clock, secret input,
/// stdio writers, and an environment-variable lookup closure (enabling zero-`unsafe`
/// secret-env injection in integration tests under Rust 2024 `#![forbid(unsafe_code)]`).
#[allow(clippy::too_many_lines)]
pub async fn run_cli_with_io_clock_and_env<F>(
    cli: Cli,
    kdf_params: KdfParams,
    clock: CliClock,
    input: &mut dyn SecretInput,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    env_lookup: F,
) -> Result<(), CliError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let env_cfg =
        ClientEnvironmentConfig::from_lookup(|k| env_lookup(k).and_then(|v| v.into_string().ok()));
    let server_url = cli
        .server_url
        .clone()
        .unwrap_or_else(|| env_cfg.server_url.clone());

    let prompt_for_storage = if command_may_use_storage(&cli.command) {
        Some((&mut *input, &mut *stderr))
    } else {
        None
    };
    let plan = resolve_storage_plan(&cli, &env_lookup, &env_cfg, prompt_for_storage)?;

    if matches!(cli.command, Commands::Status) {
        return render_status_output(env_cfg, &server_url, &plan, cli.json, stdout);
    }

    let config_dir = match cli.config_dir {
        Some(dir) => dir,
        None => SessionStore::default_config_dir()?,
    };
    let api = VeilApiClient::new(&server_url)?.with_clock(Arc::clone(&clock));
    let store = SessionStore::new(config_dir);
    let registry = PurgeRegistry::new();
    let _purge_guard = registry.termination_guard();

    let env_require_blob_commitments = match env_lookup("VEIL_REQUIRE_BLOB_COMMITMENTS") {
        None => false,
        Some(raw) => {
            let text = raw.to_string_lossy();
            let trimmed = text.trim();
            if trimmed.is_empty() {
                false
            } else {
                match trimmed.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => true,
                    "false" | "0" | "no" => false,
                    _ => {
                        return Err(CliError::Config(format!(
                            "invalid VEIL_REQUIRE_BLOB_COMMITMENTS `{trimmed}`: expected true/false"
                        )));
                    }
                }
            }
        }
    };
    let require_blob_commitments = cli.require_blob_commitments || env_require_blob_commitments;

    let mut ctx = CommandContext {
        api,
        store,
        sync_root: plan.status_sync_root,
        storage: plan.storage,
        pinned_capability_key_fingerprint: cli.server_capability_key_fingerprint,
        require_blob_commitments,
        json: cli.json,
        kdf_params,
        registry,
        clock,
        input,
        stdout,
        stderr,
    };

    match &cli.command {
        Commands::Register(args) => {
            let _ = commands::auth::register(&mut ctx, args).await?;
        }
        Commands::Login(args) => {
            let _ = commands::auth::login(&mut ctx, args).await?;
        }
        Commands::Logout => {
            let _ = commands::auth::logout(&mut ctx).await?;
        }
        Commands::Whoami => {
            let _ = commands::auth::whoami(&mut ctx).await?;
        }
        Commands::Totp(totp_args) => match &totp_args.command {
            TotpCommand::Enroll(enroll_args) => {
                commands::totp::enroll(&mut ctx, enroll_args).await?;
            }
            TotpCommand::Confirm(code_args) => {
                let _ = commands::totp::confirm(&mut ctx, code_args).await?;
            }
            TotpCommand::Verify(code_args) => {
                let _ = commands::totp::verify(&mut ctx, code_args).await?;
            }
        },
        Commands::Identity(id_args) => match &id_args.command {
            IdentityCommand::Init(init_args) => {
                let _ = Box::pin(commands::identity::init(&mut ctx, init_args)).await?;
            }
            IdentityCommand::Show(show_args) => {
                let _ = Box::pin(commands::identity::show(&mut ctx, show_args)).await?;
            }
            IdentityCommand::Pin(pin_args) => {
                let _ = Box::pin(commands::identity::pin(&mut ctx, pin_args)).await?;
            }
            IdentityCommand::Recover(recover_args) => {
                let _ = Box::pin(commands::identity::recover(&mut ctx, recover_args)).await?;
            }
        },
        Commands::Device(dev_args) => match &dev_args.command {
            DeviceCommand::Enroll(enroll_args) => {
                let _ = Box::pin(commands::device::enroll(&mut ctx, enroll_args)).await?;
            }
            DeviceCommand::PairInit(pair_init_args) => {
                let _ = Box::pin(commands::device::pair_init(&mut ctx, pair_init_args)).await?;
            }
            DeviceCommand::PairApprove(pair_approve_args) => {
                let _ =
                    Box::pin(commands::device::pair_approve(&mut ctx, pair_approve_args)).await?;
            }
            DeviceCommand::List => {
                let _ = Box::pin(commands::device::list(&mut ctx)).await?;
            }
            DeviceCommand::Revoke(revoke_args) => {
                let _ = Box::pin(commands::device::revoke(&mut ctx, revoke_args)).await?;
            }
        },
        Commands::Workspace(ws_args) => match &ws_args.command {
            WorkspaceCommand::Create(create_args) => {
                let _ = Box::pin(commands::workspace::create(&mut ctx, create_args)).await?;
            }
            WorkspaceCommand::Mount(mount_args) => {
                let _ = Box::pin(commands::workspace::mount(&mut ctx, mount_args)).await?;
            }
            WorkspaceCommand::Status(status_args) => {
                let _ = Box::pin(commands::workspace::status(&mut ctx, status_args)).await?;
            }
            WorkspaceCommand::AddMember(add_member_args) => {
                let _ =
                    Box::pin(commands::workspace::add_member(&mut ctx, add_member_args)).await?;
            }
            WorkspaceCommand::AddDevice(add_device_args) => {
                let _ =
                    Box::pin(commands::workspace::add_device(&mut ctx, add_device_args)).await?;
            }
            WorkspaceCommand::RotateWkek(rotate_args) => {
                let _ = Box::pin(commands::workspace::rotate_wkek(&mut ctx, rotate_args)).await?;
            }
            WorkspaceCommand::RotateAll(rotate_all_args) => {
                let _ =
                    Box::pin(commands::workspace::rotate_all(&mut ctx, rotate_all_args)).await?;
            }
        },
        Commands::Encrypt(args) => {
            let _ = Box::pin(commands::documents::encrypt(&mut ctx, args)).await?;
        }
        Commands::List(args) => {
            let _ = Box::pin(commands::documents::list(&mut ctx, args)).await?;
        }
        Commands::Open(args) => {
            let _ = Box::pin(commands::documents::open(&mut ctx, args)).await?;
        }
        Commands::Update(args) => {
            let _ = Box::pin(commands::documents::update(&mut ctx, args)).await?;
        }
        Commands::Share(args) => {
            let _ = Box::pin(commands::documents::share(&mut ctx, args)).await?;
        }
        Commands::Admin(admin_args) => match &admin_args.command {
            AdminCommand::AuditCheckpoint(ckpt_args) => match &ckpt_args.command {
                AdminAuditCheckpointCommand::Verify(verify_args) => {
                    let _ = Box::pin(commands::admin::audit_checkpoint_verify(
                        &mut ctx,
                        verify_args,
                    ))
                    .await?;
                }
                AdminAuditCheckpointCommand::Pin(pin_args) => {
                    let _ =
                        Box::pin(commands::admin::audit_checkpoint_pin(&mut ctx, pin_args)).await?;
                }
            },
            AdminCommand::AuditVerify(verify_args) => {
                let _ = Box::pin(commands::admin::audit_checkpoint_verify(
                    &mut ctx,
                    verify_args,
                ))
                .await?;
            }
        },
        Commands::Status => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clap_rejects_password_and_passphrase_argv_flags() {
        // Security invariant: passwords and passphrases must NEVER be accepted via argv.
        assert!(
            Cli::try_parse_from([
                "veil",
                "register",
                "--email",
                "a@b.com",
                "--password",
                "leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["veil", "login", "--email", "a@b.com", "--password", "leak"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["veil", "login", "--email", "a@b.com", "--totp", "123456"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "admin",
                "audit-checkpoint",
                "verify",
                "--passphrase",
                "leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "admin",
                "audit-checkpoint",
                "pin",
                "--password",
                "leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["veil", "admin", "audit-verify", "--passphrase", "leak"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "device",
                "enroll",
                "--device-id",
                "dev_01",
                "--passphrase",
                "leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["veil", "identity", "init", "--root-passphrase", "leak"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "identity",
                "recover",
                "--recovery-key",
                "veilrec1leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["veil", "identity", "recover", "--root-passphrase", "leak"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "device",
                "pair-approve",
                "--device-id",
                "dev_02",
                "--sas",
                "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH",
                "--root-passphrase",
                "leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "open",
                "--workspace-id",
                "ws_01",
                "--resource-id",
                "res_01",
                "--passphrase",
                "leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "open",
                "--workspace-id",
                "ws_01",
                "--resource-id",
                "res_01",
                "--inspect-only",
                "--output",
                "/tmp/out.bin"
            ])
            .is_err()
        );
        // Direct Nextcloud WebDAV secrets must NEVER be accepted as raw argv flags.
        assert!(
            Cli::try_parse_from([
                "veil",
                "--nextcloud-url",
                "https://cloud.example.com",
                "--nextcloud-user",
                "alice",
                "--nextcloud-password",
                "leak",
                "status",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "--nextcloud-url",
                "https://cloud.example.com",
                "--nextcloud-user",
                "alice",
                "--nextcloud-app-password",
                "leak",
                "status",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "--nextcloud-url",
                "https://cloud.example.com",
                "--nextcloud-user",
                "alice",
                "--nextcloud-bearer-token",
                "leak",
                "status",
            ])
            .is_err()
        );
    }

    #[test]
    fn clap_parses_global_flags_and_all_auth_totp_device_subcommands() {
        let reg = Cli::try_parse_from([
            "veil",
            "--server-url",
            "http://127.0.0.1:9999",
            "--config-dir",
            "/tmp/veil-test",
            "--sync-root",
            "/tmp/veil-sync",
            "--json",
            "register",
            "--email",
            "alice@veil.test",
            "--password-stdin",
        ])
        .unwrap();
        assert_eq!(reg.server_url.as_deref(), Some("http://127.0.0.1:9999"));
        assert_eq!(reg.config_dir, Some(PathBuf::from("/tmp/veil-test")));
        assert_eq!(reg.sync_root, Some(PathBuf::from("/tmp/veil-sync")));
        assert!(reg.json);
        assert!(matches!(reg.command, Commands::Register(_)));

        let totp_enroll =
            Cli::try_parse_from(["veil", "totp", "enroll", "--password-stdin"]).unwrap();
        assert!(matches!(
            totp_enroll.command,
            Commands::Totp(TotpArgs {
                command: TotpCommand::Enroll(TotpEnrollArgs {
                    password_stdin: true
                })
            })
        ));

        let totp_confirm =
            Cli::try_parse_from(["veil", "totp", "confirm", "--code", "654321", "--json"]).unwrap();
        assert!(totp_confirm.json);
        let dbg = format!("{totp_confirm:?}");
        assert!(
            !dbg.contains("654321"),
            "TotpCodeArgs Debug must redact code"
        );
        assert!(dbg.contains("[REDACTED]"));

        let dev_enroll = Cli::try_parse_from([
            "veil",
            "device",
            "enroll",
            "--device-id",
            "dev_laptop_01",
            "--label",
            "Work Laptop",
            "--passphrase-stdin",
            "--totp-stdin",
        ])
        .unwrap();
        assert!(matches!(
            dev_enroll.command,
            Commands::Device(DeviceArgs {
                command: DeviceCommand::Enroll(_)
            })
        ));
    }

    #[test]
    fn clap_parses_workspace_and_document_workflow_subcommands() {
        let ws_create = Cli::try_parse_from([
            "veil",
            "--sync-root",
            "/tmp/nc",
            "workspace",
            "create",
            "--name",
            "Board M&A",
            "--cipher",
            "chacha20poly1305",
        ])
        .unwrap();
        assert!(matches!(
            ws_create.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::Create(WorkspaceCreateArgs {
                    cipher: CliCipherSuite::ChaCha20Poly1305,
                    ..
                })
            })
        ));

        let ws_mount = Cli::try_parse_from([
            "veil",
            "workspace",
            "mount",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(
            ws_mount.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::Mount(_)
            })
        ));

        let enc = Cli::try_parse_from([
            "veil",
            "encrypt",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--input",
            "/tmp/secret.pdf",
            "--virtual-path",
            "/Board/Q4_Report.pdf",
            "--cipher",
            "aes256gcm",
            "--passphrase-stdin",
            "--totp-stdin",
        ])
        .unwrap();
        assert!(matches!(enc.command, Commands::Encrypt(_)));

        let list = Cli::try_parse_from([
            "veil",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(list.command, Commands::List(_)));

        let open = Cli::try_parse_from([
            "veil",
            "open",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_doc_1",
            "--inspect-only",
        ])
        .unwrap();
        assert!(matches!(open.command, Commands::Open(_)));

        let update = Cli::try_parse_from([
            "veil",
            "update",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_doc_1",
            "--input",
            "/tmp/secret_v2.pdf",
        ])
        .unwrap();
        assert!(matches!(update.command, Commands::Update(_)));

        let share = Cli::try_parse_from([
            "veil",
            "share",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_doc_1",
            "--recipient-user",
            "usr_bob",
        ])
        .unwrap();
        assert!(matches!(share.command, Commands::Share(_)));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clap_parses_m5_wkek_subcommands_aliases_and_rejects_secret_argv_flags() {
        // M5 aliases (`upload`/`download`), `--restricted`, and `workspace` subcommands.
        let upload_restricted = Cli::try_parse_from([
            "veil",
            "upload",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--input",
            "/tmp/exec.pdf",
            "--virtual-path",
            "/Exec/Comp.pdf",
            "--restricted",
        ])
        .unwrap();
        assert!(matches!(
            upload_restricted.command,
            Commands::Encrypt(EncryptArgs {
                restricted: true,
                ..
            })
        ));

        let download = Cli::try_parse_from([
            "veil",
            "download",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_doc_1",
            "--inspect-only",
        ])
        .unwrap();
        assert!(matches!(download.command, Commands::Open(_)));

        let add_member = Cli::try_parse_from([
            "veil",
            "workspace",
            "add-member",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--user-id",
            "usr_alice",
            "--role",
            "editor",
            "--passphrase-stdin",
        ])
        .unwrap();
        assert!(matches!(
            add_member.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::AddMember(_)
            })
        ));

        let add_device = Cli::try_parse_from([
            "veil",
            "workspace",
            "add-device",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--target-device-id",
            "dev_laptop_2",
        ])
        .unwrap();
        assert!(matches!(
            add_device.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::AddDevice(_)
            })
        ));

        let rotate_wkek = Cli::try_parse_from([
            "veil",
            "workspace",
            "remove-member",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--remove-member",
            "usr_alice",
        ])
        .unwrap();
        assert!(matches!(
            rotate_wkek.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::RotateWkek(_)
            })
        ));

        let rotate_all = Cli::try_parse_from([
            "veil",
            "workspace",
            "rotate-all",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--force",
        ])
        .unwrap();
        assert!(matches!(
            rotate_all.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::RotateAll(WorkspaceRotateAllArgs { force: true, .. })
            })
        ));

        let ws_status = Cli::try_parse_from([
            "veil",
            "workspace",
            "status",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--device-id",
            "dev_laptop_2",
            "--passphrase-stdin",
            "--totp-stdin",
        ])
        .unwrap();
        assert!(matches!(
            ws_status.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::Status(WorkspaceStatusArgs {
                    ref workspace_id,
                    ref device_id,
                    passphrase_stdin: true,
                    totp_stdin: true,
                })
            }) if workspace_id == "ws_00000000-0000-4000-8000-000000000001"
                && device_id.as_deref() == Some("dev_laptop_2")
        ));
        assert!(!command_requires_storage(&ws_status.command));
        assert!(command_may_use_storage(&ws_status.command));

        let env_cfg = ClientEnvironmentConfig::default();
        let no_env = |_: &str| -> Option<OsString> { None };
        let plan_unconfigured = resolve_storage_plan(&ws_status, &no_env, &env_cfg, None).unwrap();
        assert!(matches!(
            plan_unconfigured.storage,
            CliStorageConfig::Unconfigured
        ));

        let ws_status_local = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud-local",
            "--sync-root",
            "/tmp/veil-sync-status-test",
            "workspace",
            "status",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        let plan_local = resolve_storage_plan(&ws_status_local, &no_env, &env_cfg, None).unwrap();
        assert!(matches!(
            plan_local.storage,
            CliStorageConfig::NextcloudLocal { .. }
        ));

        // Security invariant: new workspace subcommands must never accept --passphrase / --password / --totp.
        for subcmd in [
            "status",
            "add-member",
            "add-device",
            "rotate-wkek",
            "rotate-all",
        ] {
            for forbidden in ["--passphrase", "--password", "--totp"] {
                assert!(
                    Cli::try_parse_from([
                        "veil",
                        "workspace",
                        subcmd,
                        "--workspace-id",
                        "ws_00000000-0000-4000-8000-000000000001",
                        forbidden,
                        "leak",
                    ])
                    .is_err(),
                    "subcommand `{subcmd}` must reject `{forbidden}` on argv"
                );
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clap_parses_pq_hybrid_flags_and_preserves_secret_flag_ban() {
        let classic_enroll = Cli::try_parse_from([
            "veil",
            "device",
            "enroll",
            "--device-id",
            "dev_legacy",
            "--classical-only",
        ])
        .unwrap();
        assert!(matches!(
            classic_enroll.command,
            Commands::Device(DeviceArgs {
                command: DeviceCommand::Enroll(DeviceEnrollArgs {
                    classical_only: true,
                    ..
                })
            })
        ));

        let ws_create = Cli::try_parse_from([
            "veil",
            "workspace",
            "create",
            "--name",
            "PQ Vault",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            ws_create.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::Create(WorkspaceCreateArgs {
                    require_pq: true,
                    ..
                })
            })
        ));

        let add_member = Cli::try_parse_from([
            "veil",
            "workspace",
            "add-member",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--user-id",
            "usr_bob",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            add_member.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::AddMember(WorkspaceAddMemberArgs {
                    require_pq: true,
                    ..
                })
            })
        ));

        let add_device = Cli::try_parse_from([
            "veil",
            "workspace",
            "add-device",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            add_device.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::AddDevice(WorkspaceAddDeviceArgs {
                    require_pq: true,
                    ..
                })
            })
        ));

        let rotate_wkek = Cli::try_parse_from([
            "veil",
            "workspace",
            "rotate-wkek",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            rotate_wkek.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::RotateWkek(WorkspaceRotateWkekArgs {
                    require_pq: true,
                    ..
                })
            })
        ));

        let upload = Cli::try_parse_from([
            "veil",
            "upload",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--input",
            "/tmp/a.pdf",
            "--virtual-path",
            "/a.pdf",
            "--restricted",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            upload.command,
            Commands::Encrypt(EncryptArgs {
                restricted: true,
                require_pq: true,
                ..
            })
        ));

        let update = Cli::try_parse_from([
            "veil",
            "update",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_doc_1",
            "--input",
            "/tmp/a.pdf",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            update.command,
            Commands::Update(UpdateArgs {
                require_pq: true,
                ..
            })
        ));

        let share = Cli::try_parse_from([
            "veil",
            "share",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_doc_1",
            "--recipient-user",
            "usr_bob",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            share.command,
            Commands::Share(ShareArgs {
                require_pq: true,
                ..
            })
        ));
        let rotate_all = Cli::try_parse_from([
            "veil",
            "workspace",
            "rotate-all",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--require-pq",
        ])
        .unwrap();
        assert!(matches!(
            rotate_all.command,
            Commands::Workspace(WorkspaceArgs {
                command: WorkspaceCommand::RotateAll(WorkspaceRotateAllArgs {
                    require_pq: true,
                    ..
                })
            })
        ));
    }

    #[test]
    fn status_report_includes_endpoints_and_ciphers() {
        let cfg = ClientEnvironmentConfig::default();
        let report = render_status(&cfg);
        assert!(report.contains("aes-256-gcm"));
        assert!(report.contains("chacha20-poly1305"));
        assert!(report.contains("x25519-mlkem768-hkdf-sha256-aes-256-gcm"));
        assert!(report.contains("x25519-mlkem768-hkdf-sha256-chacha20-poly1305"));
        assert!(report.contains("x25519-hkdf-sha256-aes-256-gcm"));
        assert!(report.contains("x25519-hkdf-sha256-chacha20-poly1305"));
        assert!(report.contains(&cfg.server_url));
        assert!(report.contains(&cfg.nextcloud_url));
        assert!(report.contains("storage backend:"));
    }

    #[test]
    fn clap_parses_nextcloud_webdav_and_storage_backend_flags() {
        let nc = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud",
            "--nextcloud-url",
            "https://cloud.example.com/nextcloud",
            "--nextcloud-user",
            "alice",
            "--nextcloud-root",
            "TeamVault",
            "--nextcloud-allow-insecure-http",
            "--nextcloud-password-stdin",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert_eq!(nc.storage_backend, Some(CliStorageBackendKind::Nextcloud));
        assert_eq!(
            nc.nextcloud_url.as_deref(),
            Some("https://cloud.example.com/nextcloud")
        );
        assert_eq!(nc.nextcloud_user.as_deref(), Some("alice"));
        assert_eq!(nc.nextcloud_root.as_deref(), Some("TeamVault"));
        assert!(nc.nextcloud_allow_insecure_http);
        assert!(nc.nextcloud_password_stdin);

        let local_dash = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud-local",
            "--sync-root",
            "/tmp/sync",
            "status",
        ])
        .unwrap();
        assert_eq!(
            local_dash.storage_backend,
            Some(CliStorageBackendKind::NextcloudLocal)
        );

        let local_underscore = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud_local",
            "--sync-root",
            "/tmp/sync",
            "status",
        ])
        .unwrap();
        assert_eq!(
            local_underscore.storage_backend,
            Some(CliStorageBackendKind::NextcloudLocal)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn storage_config_resolution_precedence_conflicts_and_https_security() {
        let no_env = |_: &str| -> Option<OsString> { None };

        // 1. Legacy `--sync-root` alone resolves to `NextcloudLocal`.
        let legacy_cli = Cli::try_parse_from([
            "veil",
            "--sync-root",
            "/tmp/nc-sync",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        let resolved =
            CliStorageConfig::from_cli_and_env_os_lookup(&legacy_cli, no_env, None).unwrap();
        assert_eq!(resolved.kind(), "nextcloud-local");
        assert!(matches!(
            resolved,
            CliStorageConfig::NextcloudLocal { ref sync_root } if sync_root == &PathBuf::from("/tmp/nc-sync")
        ));

        // 2. Unconfigured resolves to `Unconfigured` (non-storage commands succeed).
        let uncfg_cli = Cli::try_parse_from(["veil", "status"]).unwrap();
        let uncfg = CliStorageConfig::from_cli_and_env_os_lookup(&uncfg_cli, no_env, None).unwrap();
        assert_eq!(uncfg.kind(), "unconfigured");

        // 3. Explicit `--storage-backend nextcloud` + `--sync-root` fails closed.
        let conflict_nc = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud",
            "--sync-root",
            "/tmp/nc-sync",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&conflict_nc, no_env, None),
            Err(CliError::Config(_))
        ));

        // 4. WebDAV flag + `--sync-root` fails closed.
        let conflict_implicit = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "https://cloud.example.com",
            "--sync-root",
            "/tmp/nc-sync",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&conflict_implicit, no_env, None),
            Err(CliError::Config(_))
        ));

        // 5. Explicit `--storage-backend nextcloud-local` + `--nextcloud-url` fails closed.
        let conflict_local = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud-local",
            "--sync-root",
            "/tmp/nc-sync",
            "--nextcloud-url",
            "https://cloud.example.com",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&conflict_local, no_env, None),
            Err(CliError::Config(_))
        ));

        // 6. Both VEIL_NEXTCLOUD_APP_PASSWORD and VEIL_NEXTCLOUD_BEARER_TOKEN fail closed.
        let both_creds_cli = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "https://cloud.example.com",
            "--nextcloud-user",
            "alice",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        let both_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_APP_PASSWORD" => Some(OsString::from("app-pw-secret-111")),
            "VEIL_NEXTCLOUD_BEARER_TOKEN" => Some(OsString::from("bearer-tok-secret-222")),
            _ => None,
        };
        let both_err =
            CliStorageConfig::from_cli_and_env_os_lookup(&both_creds_cli, both_env, None)
                .unwrap_err();
        let both_msg = format!("{both_err}");
        assert!(!both_msg.contains("app-pw-secret-111"));
        assert!(!both_msg.contains("bearer-tok-secret-222"));

        // 7. Control chars in secret env var fail closed without echoing secret.
        let bad_pw_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_APP_PASSWORD" => Some(OsString::from("bad-secret\r\nInjected: 1")),
            _ => None,
        };
        let ctrl_err =
            CliStorageConfig::from_cli_and_env_os_lookup(&both_creds_cli, bad_pw_env, None)
                .unwrap_err();
        let ctrl_msg = format!("{ctrl_err}");
        assert!(!ctrl_msg.contains("bad-secret"));
        assert!(!ctrl_msg.contains("Injected"));

        // 8. HTTPS-only enforced by default; loopback HTTP requires `--nextcloud-allow-insecure-http`;
        //    non-loopback HTTP is rejected even when `--nextcloud-allow-insecure-http` is set.
        let pw_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_APP_PASSWORD" => Some(OsString::from("valid-app-pass-999")),
            _ => None,
        };
        let loopback_http_denied = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "http://127.0.0.1:8088",
            "--nextcloud-user",
            "alice",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(
            CliStorageConfig::from_cli_and_env_os_lookup(&loopback_http_denied, pw_env, None)
                .is_err()
        );

        let loopback_http_allowed = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "http://127.0.0.1:8088",
            "--nextcloud-user",
            "alice",
            "--nextcloud-allow-insecure-http",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        let allowed_cfg =
            CliStorageConfig::from_cli_and_env_os_lookup(&loopback_http_allowed, pw_env, None)
                .unwrap();
        assert_eq!(allowed_cfg.kind(), "nextcloud");

        let remote_http_denied = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "http://cloud.example.com",
            "--nextcloud-user",
            "alice",
            "--nextcloud-allow-insecure-http",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(
            CliStorageConfig::from_cli_and_env_os_lookup(&remote_http_denied, pw_env, None)
                .is_err()
        );

        // 9. Stdin password prompt works when `--nextcloud-password-stdin` is set and no env secret is present.
        let stdin_cli = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "https://cloud.example.com",
            "--nextcloud-user",
            "alice",
            "--nextcloud-password-stdin",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        let mut scripted = ScriptedSecretInput::from_stdin_lines(["stdin-app-pw-secret-777"]);
        let mut stderr = Vec::new();
        let stdin_cfg = CliStorageConfig::from_cli_and_env_os_lookup(
            &stdin_cli,
            no_env,
            Some((&mut scripted, &mut stderr)),
        )
        .unwrap();
        let dbg = format!("{stdin_cfg:?}");
        assert!(!dbg.contains("stdin-app-pw-secret-777"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn storage_config_debug_and_url_sanitizer_redact_all_secrets() {
        let pw_cfg =
            CliStorageConfig::NextcloudWebDav(Box::new(NextcloudWebDavConfig::with_app_password(
                "https://alice:url-secret-pw@cloud.example.com/dav?token=qsecret#fsecret",
                "alice",
                "app-password-secret-xyz",
            )));
        let pw_dbg = format!("{pw_cfg:?}");
        assert!(!pw_dbg.contains("app-password-secret-xyz"));
        assert!(!pw_dbg.contains("url-secret-pw"));
        assert!(!pw_dbg.contains("qsecret"));
        assert!(!pw_dbg.contains("fsecret"));
        assert!(pw_dbg.contains("[REDACTED]"));

        let tok = BearerToken::new("bearer-secret-token-abc").unwrap();
        let bearer_cfg = CliStorageConfig::NextcloudWebDav(Box::new(NextcloudWebDavConfig::new(
            "https://cloud.example.com",
            "alice",
            NextcloudWebDavAuth::bearer_token(tok),
        )));
        let bearer_dbg = format!("{bearer_cfg:?}");
        assert!(!bearer_dbg.contains("bearer-secret-token-abc"));
        assert!(bearer_dbg.contains("[REDACTED]"));

        let sanitized = sanitize_url_for_display(
            "https://alice:embedded-pw@cloud.example.com/nextcloud?auth=leak#frag",
        );
        assert_eq!(sanitized, "https://cloud.example.com/nextcloud");
        assert!(!sanitized.contains("embedded-pw"));
        assert!(!sanitized.contains("leak"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dev_env_example_and_nextcloud_local_fallback_alignment() {
        let dev_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_URL" => Some(OsString::from("http://127.0.0.1:8088")),
            "VEIL_NEXTCLOUD_SYNC_DIR" => Some(OsString::from("/tmp/sync")),
            _ => None,
        };

        // 1. M7: Ambient `VEIL_NEXTCLOUD_URL` + `VEIL_NEXTCLOUD_SYNC_DIR` with unset
        //    `VEIL_STORAGE_BACKEND` MUST NOT silently switch into `nextcloud-local`:
        //    - `veil status` reports `unconfigured`.
        //    - storage-requiring commands (`veil list`) fail fast with `CliError::Config` (M9).
        let implicit_list_cli = Cli::try_parse_from([
            "veil",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&implicit_list_cli, dev_env, None),
            Err(CliError::Config(_))
        ));

        let status_cli = Cli::try_parse_from(["veil", "status"]).unwrap();
        let mut input = ScriptedSecretInput::from_stdin_lines(std::iter::empty::<&str>());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_cli_with_io_clock_and_env(
            status_cli,
            KdfParams::owasp_recommended(),
            Arc::new(Utc::now),
            &mut input,
            &mut stdout,
            &mut stderr,
            dev_env,
        )
        .await
        .unwrap();
        let status_text = String::from_utf8(stdout).unwrap();
        assert!(status_text.contains("storage backend: unconfigured"));
        assert!(status_text.contains("nextcloud endpoint: http://127.0.0.1:8088"));

        // 2. Explicit `--storage-backend nextcloud-local` + `.env.dev.example`-style env resolves cleanly.
        let explicit_local_cli = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud-local",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        let explicit_cfg =
            CliStorageConfig::from_cli_and_env_os_lookup(&explicit_local_cli, dev_env, None)
                .unwrap();
        assert!(matches!(
            explicit_cfg,
            CliStorageConfig::NextcloudLocal { ref sync_root } if sync_root == &PathBuf::from("/tmp/sync")
        ));

        // 3. Explicit `--storage-backend nextcloud` reads `VEIL_NEXTCLOUD_URL` from env and ignores
        //    ambient `VEIL_NEXTCLOUD_SYNC_DIR` (matching `veil-desktop`).
        let webdav_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_URL" => Some(OsString::from("https://cloud.example.com/nextcloud")),
            "VEIL_NEXTCLOUD_USER" => Some(OsString::from("alice")),
            "VEIL_NEXTCLOUD_APP_PASSWORD" => Some(OsString::from("app-secret-pw-123")),
            "VEIL_NEXTCLOUD_SYNC_DIR" => Some(OsString::from("/tmp/ambient-sync")),
            _ => None,
        };
        let explicit_nc_cli = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        let nc_cfg =
            CliStorageConfig::from_cli_and_env_os_lookup(&explicit_nc_cli, webdav_env, None)
                .unwrap();
        assert_eq!(nc_cfg.kind(), "nextcloud");

        // 4. Explicit `--nextcloud-url` + explicit `--sync-root` fails closed.
        let explicit_conflict = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "https://cloud.example.com",
            "--sync-root",
            "/tmp/sync",
            "status",
        ])
        .unwrap();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&explicit_conflict, |_| None, None),
            Err(CliError::Config(_))
        ));

        // 5. `--storage-backend nextcloud-local` + WebDAV-specific env still fails closed.
        let local_with_user_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_URL" => Some(OsString::from("http://127.0.0.1:8088")),
            "VEIL_NEXTCLOUD_SYNC_DIR" => Some(OsString::from("/tmp/sync")),
            "VEIL_NEXTCLOUD_USER" => Some(OsString::from("alice")),
            _ => None,
        };
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(
                &explicit_local_cli,
                local_with_user_env,
                None
            ),
            Err(CliError::Config(_))
        ));

        // 6. M9: Best-effort `veil share` still resolves `Unconfigured` cleanly (does NOT fail fast).
        let share_cli = Cli::try_parse_from([
            "veil",
            "share",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_00000000-0000-4000-8000-000000000002",
            "--recipient-user",
            "bob",
        ])
        .unwrap();
        let share_cfg =
            CliStorageConfig::from_cli_and_env_os_lookup(&share_cli, |_| None, None).unwrap();
        assert_eq!(share_cfg.kind(), "unconfigured");

        // 7. M8: `VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=false` does NOT activate WebDAV mode,
        //    while malformed boolean values fail closed.
        let allow_false_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP" => Some(OsString::from("false")),
            _ => None,
        };
        let local_flag_cli = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud-local",
            "--sync-root",
            "/tmp/sync",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert_eq!(
            CliStorageConfig::from_cli_and_env_os_lookup(&local_flag_cli, allow_false_env, None)
                .unwrap()
                .kind(),
            "nextcloud-local"
        );
        let status_allow_false = Cli::try_parse_from(["veil", "status"]).unwrap();
        assert_eq!(
            CliStorageConfig::from_cli_and_env_os_lookup(
                &status_allow_false,
                allow_false_env,
                None
            )
            .unwrap()
            .kind(),
            "unconfigured"
        );
        let allow_bad_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP" => Some(OsString::from("notabool")),
            _ => None,
        };
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&status_allow_false, allow_bad_env, None),
            Err(CliError::Config(_))
        ));

        // 8. Secret env alignment: empty string treated as unset; whitespace-only fails closed.
        let empty_secret_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_APP_PASSWORD" | "VEIL_NEXTCLOUD_BEARER_TOKEN" => {
                Some(OsString::from(""))
            }
            _ => None,
        };
        assert_eq!(
            CliStorageConfig::from_cli_and_env_os_lookup(
                &status_allow_false,
                empty_secret_env,
                None
            )
            .unwrap()
            .kind(),
            "unconfigured"
        );
        let ws_only_pw_env = |k: &str| match k {
            "VEIL_NEXTCLOUD_APP_PASSWORD" => Some(OsString::from("   ")),
            _ => None,
        };
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&status_allow_false, ws_only_pw_env, None),
            Err(CliError::Config(_))
        ));

        // 9. M6: `VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH` and `--nextcloud-custom-ca-pem-path`
        //    validate PEM certificates, count as WebDAV settings, and attach PEM to config.
        let tmp_dir = tempfile::tempdir().unwrap();
        let good_pem = tmp_dir.path().join("ca-good.pem");
        let bad_pem = tmp_dir.path().join("ca-bad.pem");
        std::fs::write(
            &good_pem,
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(&bad_pem, b"NOT A CERTIFICATE").unwrap();

        let good_pem_os = good_pem.as_os_str().to_os_string();
        let ca_env = move |k: &str| match k {
            "VEIL_NEXTCLOUD_URL" => Some(OsString::from("https://cloud.example.com")),
            "VEIL_NEXTCLOUD_USER" => Some(OsString::from("alice")),
            "VEIL_NEXTCLOUD_APP_PASSWORD" => Some(OsString::from("valid-pw-123")),
            "VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH" => Some(good_pem_os.clone()),
            _ => None,
        };
        let ca_resolved =
            CliStorageConfig::from_cli_and_env_os_lookup(&implicit_list_cli, ca_env, None).unwrap();
        match ca_resolved {
            CliStorageConfig::NextcloudWebDav(cfg) => {
                assert!(cfg.custom_ca_pem.is_some());
            }
            other => panic!("expected NextcloudWebDav with custom CA PEM, got {other:?}"),
        }

        let bad_ca_cli = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "https://cloud.example.com",
            "--nextcloud-user",
            "alice",
            "--nextcloud-custom-ca-pem-path",
            bad_pem.to_str().unwrap(),
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(
                &bad_ca_cli,
                |k| (k == "VEIL_NEXTCLOUD_APP_PASSWORD").then(|| OsString::from("valid-pw-123")),
                None
            ),
            Err(CliError::Config(_))
        ));

        // Custom CA PEM counts as a WebDAV setting and conflicts with `--storage-backend nextcloud-local`.
        let good_pem_conflict = good_pem.as_os_str().to_os_string();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(
                &local_flag_cli,
                move |k| (k == "VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH")
                    .then(|| good_pem_conflict.clone()),
                None
            ),
            Err(CliError::Config(_))
        ));
    }

    #[test]
    fn share_stdin_preflight_validates_transport_before_reading_secret_and_empty_ca_env_is_unset() {
        // 1. `veil share --nextcloud-password-stdin` with plaintext non-loopback `http://` MUST
        //    fail closed during preflight validation WITHOUT reading/consuming stdin.
        let insecure_share_cli = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "http://cloud.example.com",
            "--nextcloud-user",
            "alice",
            "--nextcloud-password-stdin",
            "share",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_00000000-0000-4000-8000-000000000002",
            "--recipient-user",
            "bob",
        ])
        .unwrap();
        let mut input = ScriptedSecretInput::from_stdin_lines(["should-never-be-consumed"]);
        let mut stderr = Vec::new();
        let err = CliStorageConfig::from_cli_and_env_os_lookup(
            &insecure_share_cli,
            |_| None,
            Some((&mut input, &mut stderr)),
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::Storage(_)),
            "expected HTTPS transport preflight error, got: {err:?}"
        );
        // Verify the scripted stdin secret was NOT consumed by the failed preflight check.
        let remaining = input
            .read_secret("verify-unread: ", true, &mut stderr)
            .expect("stdin secret line must remain unconsumed after preflight rejection");
        assert_eq!(remaining.expose_secret(), "should-never-be-consumed");

        // 2. Valid HTTPS `veil share --nextcloud-password-stdin` still reads stdin and resolves
        //    direct WebDAV storage.
        let https_share_cli = Cli::try_parse_from([
            "veil",
            "--nextcloud-url",
            "https://cloud.example.com",
            "--nextcloud-user",
            "alice",
            "--nextcloud-password-stdin",
            "share",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
            "--resource-id",
            "res_00000000-0000-4000-8000-000000000002",
            "--recipient-user",
            "bob",
        ])
        .unwrap();
        let mut ok_input = ScriptedSecretInput::from_stdin_lines(["valid-share-pw"]);
        let mut ok_stderr = Vec::new();
        let resolved = CliStorageConfig::from_cli_and_env_os_lookup(
            &https_share_cli,
            |_| None,
            Some((&mut ok_input, &mut ok_stderr)),
        )
        .unwrap();
        assert_eq!(resolved.kind(), "nextcloud");

        // 3. Empty or whitespace-only `VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH` in env is treated as
        //    unset (matching `veil-desktop` and `optional_path_env`) and does NOT activate WebDAV
        //    or conflict with `--storage-backend nextcloud-local`.
        let status_cli = Cli::try_parse_from(["veil", "status"]).unwrap();
        let local_cli = Cli::try_parse_from([
            "veil",
            "--storage-backend",
            "nextcloud-local",
            "--sync-root",
            "/tmp/sync",
            "list",
            "--workspace-id",
            "ws_00000000-0000-4000-8000-000000000001",
        ])
        .unwrap();
        for placeholder in ["", "   "] {
            let env_fn = move |k: &str| {
                (k == "VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH").then(|| OsString::from(placeholder))
            };
            assert_eq!(
                CliStorageConfig::from_cli_and_env_os_lookup(&status_cli, env_fn, None)
                    .unwrap()
                    .kind(),
                "unconfigured"
            );
            assert_eq!(
                CliStorageConfig::from_cli_and_env_os_lookup(&local_cli, env_fn, None)
                    .unwrap()
                    .kind(),
                "nextcloud-local"
            );
        }

        // Explicit CLI `--nextcloud-custom-ca-pem-path ""` is rejected by clap, and whitespace-only
        // `"   "` fails closed during config validation.
        assert!(
            Cli::try_parse_from(["veil", "--nextcloud-custom-ca-pem-path", "", "status"]).is_err()
        );
        let ws_cli_flag =
            Cli::try_parse_from(["veil", "--nextcloud-custom-ca-pem-path", "   ", "status"])
                .unwrap();
        assert!(matches!(
            CliStorageConfig::from_cli_and_env_os_lookup(&ws_cli_flag, |_| None, None),
            Err(CliError::Config(_))
        ));
    }

    #[test]
    fn sanitize_url_for_display_rejects_non_http_malformed_and_at_in_path_without_leaking_secrets()
    {
        let adversarial_urls = [
            "davs:/alice:TOPSECRET@cloud.example/nextcloud",
            "davs:alice:TOPSECRET@cloud.example/nextcloud",
            "alice:TOPSECRET@cloud.example/nextcloud",
            "custom:/alice:TOPSECRET@cloud.example/nextcloud",
            "file:///alice:TOPSECRET@cloud.example/nextcloud",
            "https://cloud.example/alice:TOPSECRET@evil",
            "https://cloud.example/nextcloud\r\nX-Injected: TOPSECRET",
        ];
        for raw in adversarial_urls {
            let out = sanitize_url_for_display(raw);
            assert_eq!(out, "<invalid URL>", "input `{raw}` must not echo");
            assert!(!out.contains("TOPSECRET"), "secret leaked for `{raw}`");
            assert!(!out.contains("alice"), "username leaked for `{raw}`");
        }

        // Valid origin URLs preserve clean formatting without unexpected trailing slashes.
        assert_eq!(
            sanitize_url_for_display("http://127.0.0.1:8443"),
            "http://127.0.0.1:8443"
        );
        assert_eq!(
            sanitize_url_for_display("http://127.0.0.1:8088"),
            "http://127.0.0.1:8088"
        );
        assert_eq!(
            sanitize_url_for_display("https://cloud.example.com/"),
            "https://cloud.example.com/"
        );
        assert_eq!(
            sanitize_url_for_display(
                "https://alice:TOPSECRET@api.example.com/?token=QSECRET999#FSECRET888"
            ),
            "https://api.example.com"
        );
    }

    #[tokio::test]
    async fn status_output_and_cli_debug_redact_server_and_nextcloud_url_secrets() {
        let secret_server_url =
            "https://alice:TOPSECRET@api.example.com/?token=QSECRET999#FSECRET888";
        let secret_nc_url =
            "https://bob:NCSECRET111@cloud.example.com/nextcloud?auth=NCQUERY222#NCFRAG333";

        // 1. Text `veil --server-url ... status` redacts all embedded secrets.
        let text_cli =
            Cli::try_parse_from(["veil", "--server-url", secret_server_url, "status"]).unwrap();
        let mut input = ScriptedSecretInput::from_stdin_lines(std::iter::empty::<&str>());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_cli_with_io_clock_and_env(
            text_cli,
            KdfParams::owasp_recommended(),
            Arc::new(Utc::now),
            &mut input,
            &mut stdout,
            &mut stderr,
            |_| None,
        )
        .await
        .unwrap();
        let text_out = String::from_utf8(stdout).unwrap();
        assert!(text_out.contains("orchestration server: https://api.example.com"));
        for secret in ["TOPSECRET", "QSECRET999", "FSECRET888", "alice"] {
            assert!(
                !text_out.contains(secret),
                "text status leaked `{secret}`: {text_out}"
            );
        }

        // 2. JSON `veil --json --server-url ... status` redacts all embedded secrets.
        let json_cli = Cli::try_parse_from([
            "veil",
            "--json",
            "--server-url",
            secret_server_url,
            "status",
        ])
        .unwrap();
        let mut json_stdout = Vec::new();
        let mut json_stderr = Vec::new();
        run_cli_with_io_clock_and_env(
            json_cli,
            KdfParams::owasp_recommended(),
            Arc::new(Utc::now),
            &mut input,
            &mut json_stdout,
            &mut json_stderr,
            |_| None,
        )
        .await
        .unwrap();
        let json_out = String::from_utf8(json_stdout).unwrap();
        assert!(json_out.contains("\"server_url\": \"https://api.example.com\""));
        for secret in ["TOPSECRET", "QSECRET999", "FSECRET888", "alice"] {
            assert!(
                !json_out.contains(secret),
                "JSON status leaked `{secret}`: {json_out}"
            );
        }

        // 3. `Cli::Debug` redacts both `server_url` and `nextcloud_url` (valid and malformed).
        let debug_cli = Cli::try_parse_from([
            "veil",
            "--server-url",
            secret_server_url,
            "--nextcloud-url",
            secret_nc_url,
            "status",
        ])
        .unwrap();
        let dbg = format!("{debug_cli:?}");
        for secret in [
            "TOPSECRET",
            "QSECRET999",
            "FSECRET888",
            "alice",
            "NCSECRET111",
            "NCQUERY222",
            "NCFRAG333",
            "bob",
        ] {
            assert!(!dbg.contains(secret), "Cli::Debug leaked `{secret}`: {dbg}");
        }
        assert!(dbg.contains("https://api.example.com"));
        assert!(dbg.contains("https://cloud.example.com/nextcloud"));

        let malformed_debug_cli = Cli::try_parse_from([
            "veil",
            "--server-url",
            "davs:/alice:TOPSECRET@api.example.com",
            "--nextcloud-url",
            "alice:NCSECRET111@cloud.example/nextcloud",
            "status",
        ])
        .unwrap();
        let malformed_dbg = format!("{malformed_debug_cli:?}");
        assert!(!malformed_dbg.contains("TOPSECRET"));
        assert!(!malformed_dbg.contains("NCSECRET111"));
        assert!(malformed_dbg.contains("<invalid URL>"));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_sync_paths_with_control_bytes_fail_closed_without_leaking() {
        use std::os::unix::ffi::OsStringExt as _;

        let raw_bad = OsString::from_vec(b"SECRET_NONUTF8_999\xff\xfe\r\n".to_vec());
        let status_cli = Cli::try_parse_from(["veil", "status"]).unwrap();

        for env_key in ["VEIL_SYNC_ROOT", "VEIL_NEXTCLOUD_SYNC_DIR"] {
            let bad_val = raw_bad.clone();
            let err = CliStorageConfig::from_cli_and_env_os_lookup(
                &status_cli,
                move |k| {
                    if k == env_key {
                        Some(bad_val.clone())
                    } else {
                        None
                    }
                },
                None,
            )
            .unwrap_err();
            let display = format!("{err}");
            let debug = format!("{err:?}");
            assert!(
                matches!(err, CliError::Config(_)),
                "{env_key} should fail with CliError::Config"
            );
            for rendered in [&display, &debug] {
                assert!(
                    !rendered.contains("SECRET_NONUTF8_999"),
                    "{env_key} error leaked raw prefix: {rendered}"
                );
                assert!(
                    !rendered.contains('\r') && !rendered.contains('\n'),
                    "{env_key} error leaked control bytes: {rendered}"
                );
            }
        }

        // Also reject control bytes in non-UTF-8 `--sync-root` CLI argument.
        let bad_arg_cli = Cli::try_parse_from([
            OsString::from("veil"),
            OsString::from("--sync-root"),
            raw_bad,
            OsString::from("status"),
        ])
        .unwrap();
        let arg_err =
            CliStorageConfig::from_cli_and_env_os_lookup(&bad_arg_cli, |_| None, None).unwrap_err();
        let arg_display = format!("{arg_err}");
        assert!(matches!(arg_err, CliError::Config(_)));
        assert!(!arg_display.contains("SECRET_NONUTF8_999"));
        assert!(!arg_display.contains('\r') && !arg_display.contains('\n'));
    }
}
