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
pub mod envelope_codec;
pub mod error;
pub mod keystore;
pub mod secret;
pub mod session;
pub mod workspace_state;

use core::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use veil_core::ClientEnvironmentConfig;
use veil_crypto::{
    CipherSuite, ENVELOPE_FORMAT_VERSION, KdfParams, KeyWrapAlgorithm, PurgeRegistry,
};
use zeroize::Zeroize as _;

pub use crate::capability::{
    CAPABILITY_CLAIM_SIGNING_DOMAIN, CAPABILITY_PINS_FILENAME, CAPABILITY_PINS_SCHEMA_VERSION,
    CAPABILITY_SIGNATURE_ALGORITHM, CapabilityAccessMode, CapabilityClaimsDto, CapabilityKeyPin,
    CapabilityPinStore, CapabilityPublicKeyDto, ExpectedCapabilityContext,
    SignedCapabilityClaimDto, ephemeral_retrieve_verified,
};
pub use crate::client::{
    AccountSummaryDto, CreateExchangeSessionResponseDto, CreateResourceEnvelopesResponseDto,
    DeviceKeyDto, DeviceListDto, DeviceRevokeDto, IssuedSessionDto, KeyEnvelopeAccessResponseDto,
    KeyRotateResponseDto, RoleRevokeResponseDto, STEP_UP_HEADER, SessionProfileDto,
    ShareResourceEnvelopesResponseDto, StepUpAssertionDto, TotpEnrollmentDto,
    UserDevicePublicKeyDto, UserDevicePublicKeysResponseDto, VeilApiClient,
    WorkspaceRoleAssignmentDto, WorkspaceRolesListDto, WorkspaceWrappedDekDto,
    WorkspaceWrappedDekInputDto, WrappedEnvelopeInputDto, WrappedKeyEnvelopeDto,
};
pub use crate::commands::{CliClock, CommandContext};
pub use crate::envelope_codec::{
    DekWrappingMode, PreUnlockedWorkspaceKey, RecipientDevicePublicKey, UnwrappedDocumentDek,
    WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    collect_verified_caller_active_devices, envelope_is_pq_hybrid, find_active_device_envelope,
    manifest_resource_attr_key, unwrap_dek_with_workspace_key_from_server,
    unwrap_document_dek_dual_mode, verify_server_device_against_local_keystore,
    wrap_algorithm_for_recipient, wrap_dek_with_workspace_key_for_server,
};
pub use crate::error::CliError;
pub use crate::keystore::{
    CRYPTO_POSTURE_CLASSICAL_X25519, CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768,
    EncryptedDeviceKeystore, KEYSTORE_FORMAT_VERSION, KEYSTORE_FORMAT_VERSION_V1,
    KEYSTORE_FORMAT_VERSION_V2, KEYSTORE_SALT_LEN, KeystoreKdfMetadata, UnlockedDeviceKeypair,
};
pub use crate::secret::{ScriptedSecretInput, SecretInput, SecretText, StdioSecretInput};
pub use crate::session::{
    DEVICES_SUBDIR, LocalSession, SESSION_FILENAME, SESSION_SCHEMA_VERSION, SessionStore,
};
pub use crate::workspace_state::{
    LocalWorkspaceState, WORKSPACE_STATE_VERSION, WORKSPACES_SUBDIR, WorkspaceStateStore,
};

/// Top-level Veil CLI argument parser.
#[derive(Debug, Parser)]
#[command(
    name = "veil",
    version,
    about = "Veil Zero-Knowledge Document Management CLI",
    propagate_version = true
)]
pub struct Cli {
    /// Base URL of the Veil Orchestration Server.
    #[arg(long, env = "VEIL_SERVER_URL", global = true)]
    pub server_url: Option<String>,

    /// Directory for storing owner-only CLI session state and encrypted device keystores.
    #[arg(long, env = "VEIL_CONFIG_DIR", global = true)]
    pub config_dir: Option<PathBuf>,

    /// Local Nextcloud sync root housing `/Veil/<opaque-workspace-id>/<opaque-blob-id>`.
    #[arg(long, env = "VEIL_SYNC_ROOT", global = true)]
    pub sync_root: Option<PathBuf>,

    /// Optional 64-hex SHA-256 fingerprint pin for the server's Ed25519 capability verifying key.
    #[arg(long, env = "VEIL_SERVER_CAPABILITY_KEY_FINGERPRINT", global = true)]
    pub server_capability_key_fingerprint: Option<String>,

    /// Emit machine-readable JSON output to stdout.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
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

    /// Manage client X25519 device keypairs and public-key registrations.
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

    /// Display configured endpoints and supported cryptographic suites.
    Status,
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
    /// Initiate TOTP MFA enrollment and display the one-time authenticator provisioning URI/secret.
    Enroll,

    /// Confirm pending TOTP MFA enrollment with a live 6-digit authenticator code.
    Confirm(TotpCodeArgs),

    /// Verify a live 6-digit TOTP code to obtain/refresh a fresh step-up assertion.
    Verify(TotpCodeArgs),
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
    /// Generate an X25519 keypair, enroll ONLY the public key, and seal the private key locally.
    Enroll(DeviceEnrollArgs),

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

/// Arguments for `veil device revoke`.
#[derive(Debug, Args)]
pub struct DeviceRevokeArgs {
    /// Opaque device identifier to revoke.
    #[arg(long)]
    pub device_id: String,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before revoking.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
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

    /// Mount an existing authorized opaque workspace folder in `NextcloudSyncBackend`.
    Mount(WorkspaceMountArgs),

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

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion if syncing pending envelopes.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil workspace add-member`.
#[derive(Debug, Args)]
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

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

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
    nextcloud_url: String,
    nextcloud_sync_dir: Option<String>,
}

/// Renders a human-readable status report for the current environment.
#[must_use]
pub fn render_status(config: &ClientEnvironmentConfig) -> String {
    let sync_dir = config.nextcloud_sync_dir.as_ref().map_or_else(
        || "<not configured>".to_owned(),
        |p| p.display().to_string(),
    );

    format!(
        "veil-cli v{}\n\
         veil-core v{}\n\
         envelope format: v{}\n\
         cipher suites: {}, {}\n\
         key wrap algorithms: {}, {}, {}, {}\n\
         orchestration server: {}\n\
         nextcloud endpoint: {}\n\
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
        config.server_url,
        config.nextcloud_url,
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
    server_url: String,
    sync_root: Option<PathBuf>,
    json: bool,
    stdout: &mut dyn io::Write,
) -> Result<(), CliError> {
    effective_cfg.server_url = server_url;
    effective_cfg.nextcloud_sync_dir = sync_root;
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
            nextcloud_url: effective_cfg.nextcloud_url,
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
        writeln!(stdout, "{}", render_status(&effective_cfg))?;
        stdout.flush()?;
    }
    Ok(())
}

/// Executes a parsed [`Cli`] command with injectable KDF parameters, clock, secret input,
/// stdout, and stderr for deterministic time-sensitive integration testing.
#[allow(clippy::too_many_lines)]
pub async fn run_cli_with_io_and_clock(
    cli: Cli,
    kdf_params: KdfParams,
    clock: CliClock,
    input: &mut dyn SecretInput,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<(), CliError> {
    let env_cfg = ClientEnvironmentConfig::from_env();
    let server_url = cli.server_url.unwrap_or_else(|| env_cfg.server_url.clone());
    let sync_root = cli.sync_root.or_else(|| env_cfg.nextcloud_sync_dir.clone());

    if matches!(cli.command, Commands::Status) {
        return render_status_output(env_cfg, server_url, sync_root, cli.json, stdout);
    }

    let config_dir = match cli.config_dir {
        Some(dir) => dir,
        None => SessionStore::default_config_dir()?,
    };
    let api = VeilApiClient::new(&server_url)?;
    let store = SessionStore::new(config_dir);
    let registry = PurgeRegistry::new();
    let _purge_guard = registry.termination_guard();

    let mut ctx = CommandContext {
        api,
        store,
        sync_root,
        pinned_capability_key_fingerprint: cli.server_capability_key_fingerprint,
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
            TotpCommand::Enroll => {
                commands::totp::enroll(&mut ctx).await?;
            }
            TotpCommand::Confirm(code_args) => {
                let _ = commands::totp::confirm(&mut ctx, code_args).await?;
            }
            TotpCommand::Verify(code_args) => {
                let _ = commands::totp::verify(&mut ctx, code_args).await?;
            }
        },
        Commands::Device(dev_args) => match &dev_args.command {
            DeviceCommand::Enroll(enroll_args) => {
                let _ = commands::device::enroll(&mut ctx, enroll_args).await?;
            }
            DeviceCommand::List => {
                let _ = commands::device::list(&mut ctx).await?;
            }
            DeviceCommand::Revoke(revoke_args) => {
                let _ = commands::device::revoke(&mut ctx, revoke_args).await?;
            }
        },
        Commands::Workspace(ws_args) => match &ws_args.command {
            WorkspaceCommand::Create(create_args) => {
                let _ = commands::workspace::create(&mut ctx, create_args).await?;
            }
            WorkspaceCommand::Mount(mount_args) => {
                let _ = commands::workspace::mount(&mut ctx, mount_args).await?;
            }
            WorkspaceCommand::AddMember(add_member_args) => {
                let _ = commands::workspace::add_member(&mut ctx, add_member_args).await?;
            }
            WorkspaceCommand::AddDevice(add_device_args) => {
                let _ = commands::workspace::add_device(&mut ctx, add_device_args).await?;
            }
            WorkspaceCommand::RotateWkek(rotate_args) => {
                let _ = commands::workspace::rotate_wkek(&mut ctx, rotate_args).await?;
            }
            WorkspaceCommand::RotateAll(rotate_all_args) => {
                let _ = commands::workspace::rotate_all(&mut ctx, rotate_all_args).await?;
            }
        },
        Commands::Encrypt(args) => {
            let _ = commands::documents::encrypt(&mut ctx, args).await?;
        }
        Commands::List(args) => {
            let _ = commands::documents::list(&mut ctx, args).await?;
        }
        Commands::Open(args) => {
            let _ = commands::documents::open(&mut ctx, args).await?;
        }
        Commands::Update(args) => {
            let _ = commands::documents::update(&mut ctx, args).await?;
        }
        Commands::Share(args) => {
            let _ = commands::documents::share(&mut ctx, args).await?;
        }
        Commands::Status => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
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

        // Security invariant: new workspace subcommands must never accept --passphrase / --password.
        for subcmd in ["add-member", "add-device", "rotate-wkek", "rotate-all"] {
            assert!(
                Cli::try_parse_from([
                    "veil",
                    "workspace",
                    subcmd,
                    "--workspace-id",
                    "ws_00000000-0000-4000-8000-000000000001",
                    "--passphrase",
                    "leak",
                ])
                .is_err()
            );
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
    }
}
