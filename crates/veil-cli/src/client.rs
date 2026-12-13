//! Secret-safe HTTP client for the Veil Orchestration Server (`/v1/*`).
//!
//! # Security Guarantees
//! - All secret fields returned by the server (`access_token`, `refresh_token`,
//!   `otpauth_uri`, `secret_base32`, `step_up_token`) are immediately deserialized
//!   into [`SecretText`] (zeroized on drop, redacted in `Debug`, non-`Display`,
//!   non-`Serialize`).
//! - Outgoing request bodies containing credentials or TOTP codes are serialized
//!   into [`Zeroizing<Vec<u8>>`] buffers and `Authorization` / `X-Veil-Step-Up`
//!   headers are marked sensitive.
//! - Tracing logs record ONLY HTTP method, route path, and response status —
//!   never headers, query strings, tokens, passwords, or bodies.

use core::fmt;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use reqwest::header::{self, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Method, Response, StatusCode, Url};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veil_core::dpop::{
    DPOP_NONCE_LEN, build_http_dpop_transcript, canonicalize_dpop_path_and_query,
    canonicalize_dpop_query_pairs, encode_b64url_nopad, format_dpop_proof_header,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, is_workspace_manifest_resource_id};
use veil_crypto::{CryptoError, SharedSecretHandle};
use zeroize::Zeroizing;

use crate::capability::{CapabilityAccessMode, CapabilityPublicKeyDto, SignedCapabilityClaimDto};
use crate::commands::CliClock;
use crate::error::CliError;
use crate::keystore::UnlockedDeviceKeypair;
use crate::secret::SecretText;

/// HTTP header name carrying the fresh TOTP step-up assertion token.
pub const STEP_UP_HEADER: &str = "x-veil-step-up";

/// HTTP header name carrying the opaque caller device identifier for `DPoP`.
pub const DEVICE_ID_HEADER: &str = veil_core::dpop::DEVICE_ID_HEADER;

/// HTTP header name carrying the per-request Ed25519 `DPoP` proof (`v1.<ts>.<nonce>.<sig>`).
pub const DPOP_HEADER: &str = veil_core::dpop::DPOP_HEADER;

const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Maximum accepted JSON response body size from `veil-server` (4 MiB).
pub const MAX_API_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted error response body size from `veil-server` (64 KiB).
pub const MAX_API_ERROR_RESPONSE_BYTES: usize = 64 * 1024;

/// Canonical `wkek_epoch_status` value indicating an active workspace key epoch.
pub const WKEK_EPOCH_STATUS_ACTIVE: &str = "active";

/// Canonical `wkek_epoch_status` value indicating a stale workspace key epoch requiring `rotate-wkek`.
pub const WKEK_EPOCH_STATUS_STALE: &str = "stale";

/// Canonical `wkek_stale_reason` recorded when a device key is revoked.
pub const WKEK_STALE_REASON_DEVICE_REVOKED: &str = "DEVICE_REVOKED";

/// Canonical `wkek_stale_reason` recorded when a user account and all its keys are revoked.
pub const WKEK_STALE_REASON_ACCOUNT_REVOKED: &str = "ACCOUNT_REVOKED";

/// Canonical `wkek_stale_reason` recorded when a workspace-level member role is revoked.
pub const WKEK_STALE_REASON_MEMBER_ROLE_REVOKED: &str = "MEMBER_ROLE_REVOKED";

/// Canonical `wkek_stale_reason` recorded when active workspace manifest envelopes are directly revoked.
pub const WKEK_STALE_REASON_ENVELOPE_REVOKED: &str = "ENVELOPE_REVOKED";

/// Upper bound on paginated device-directory pages fetched in a single operation before failing closed.
pub const MAX_DEVICE_KEY_PAGES: usize = 16;

// ---------------------------------------------------------------------------
// Response DTOs
// ---------------------------------------------------------------------------

/// Public account summary returned by `POST /v1/auth/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummaryDto {
    /// Opaque Veil user identifier.
    pub user_id: String,
    /// Normalized account username/email.
    pub username: String,
    /// Assigned account role.
    pub role: String,
    /// Current lifecycle status (`active`, `suspended`, `revoked`).
    pub status: String,
    /// Monotonic credential version counter.
    pub credentials_version: i64,
    /// Account creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Session token pair returned by `POST /v1/auth/login` or `POST /v1/auth/refresh`.
///
/// Intentionally omits `Serialize` and redacts tokens in `Debug`.
#[derive(Clone, Deserialize)]
pub struct IssuedSessionDto {
    /// Opaque Veil user identifier.
    pub user_id: String,
    /// Active session identifier.
    pub session_id: Uuid,
    /// Assigned account role.
    pub role: String,
    /// Short-lived opaque bearer access token.
    pub access_token: SecretText,
    /// Opaque refresh token.
    pub refresh_token: SecretText,
    /// Access token lifetime in seconds.
    pub expires_in: i64,
    /// Access token expiration timestamp.
    pub access_expires_at: DateTime<Utc>,
    /// Refresh token expiration timestamp.
    pub refresh_expires_at: DateTime<Utc>,
    /// Whether the account has confirmed TOTP MFA enrollment.
    pub totp_enrolled: bool,
}

impl fmt::Debug for IssuedSessionDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSessionDto")
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("role", &self.role)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("totp_enrolled", &self.totp_enrolled)
            .finish()
    }
}

/// Active session profile returned by `GET /v1/auth/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProfileDto {
    /// Opaque user identifier.
    pub user_id: String,
    /// Normalized username/email.
    pub username: String,
    /// Active session identifier.
    pub session_id: Uuid,
    /// Assigned account role.
    pub role: String,
    /// Whether TOTP MFA is confirmed for this account.
    pub totp_enrolled: bool,
    /// Whether the request itself carried TOTP step-up verification.
    pub totp_verified: bool,
    /// Access token expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Authoritative client IP observed by `veil-server` (peer socket or trusted reverse proxy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_client_ip: Option<String>,
    /// Authoritative UTC timestamp from `veil-server`'s clock at profile issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_time_utc: Option<DateTime<Utc>>,
}

/// One-time TOTP provisioning payload returned by `POST /v1/auth/totp/enroll`.
///
/// Intentionally omits `Serialize` and redacts `otpauth_uri` and `secret_base32` in `Debug`.
#[derive(Clone, Deserialize)]
pub struct TotpEnrollmentDto {
    /// RFC 6238 `otpauth://totp/...` provisioning URI.
    pub otpauth_uri: SecretText,
    /// Base32-encoded TOTP secret for manual authenticator setup.
    pub secret_base32: SecretText,
    /// Issuer embedded in the provisioning URI.
    pub issuer: String,
    /// Account label embedded in the provisioning URI.
    pub account_name: String,
    /// Number of decimal digits (6).
    pub digits: usize,
    /// Time-step period in seconds (30).
    pub period_seconds: u64,
    /// Hash algorithm name (`SHA1`).
    pub algorithm: String,
}

impl fmt::Debug for TotpEnrollmentDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollmentDto")
            .field("otpauth_uri", &"[REDACTED]")
            .field("secret_base32", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("digits", &self.digits)
            .field("period_seconds", &self.period_seconds)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Fresh TOTP step-up assertion returned by `/v1/auth/totp/confirm` and `/v1/auth/totp/verify`.
///
/// Intentionally omits `Serialize` and redacts `step_up_token` in `Debug`.
#[derive(Clone, Deserialize)]
pub struct StepUpAssertionDto {
    /// Opaque step-up token to send in `X-Veil-Step-Up`.
    pub step_up_token: SecretText,
    /// Freshness lifetime in seconds.
    pub expires_in: i64,
    /// Verification timestamp.
    pub verified_at: DateTime<Utc>,
    /// Expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Whether TOTP enrollment is confirmed.
    pub totp_confirmed: bool,
}

impl fmt::Debug for StepUpAssertionDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpAssertionDto")
            .field("step_up_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("verified_at", &self.verified_at)
            .field("expires_at", &self.expires_at)
            .field("totp_confirmed", &self.totp_confirmed)
            .finish()
    }
}

fn default_hardware_isolation_posture() -> String {
    "software_only".to_owned()
}

/// Registered device public key summary returned by `POST /v1/devices/enroll` and `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyDto {
    /// Opaque device identifier.
    pub device_id: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Standard Base64-encoded 32-byte X25519 public key.
    pub public_key_b64: String,
    /// Asymmetric key algorithm (`x25519` or `x25519-mlkem768`).
    pub algorithm: String,
    /// Standard Base64-encoded 1,184-byte FIPS 203 ML-KEM-768 encapsulation key
    /// (present iff `algorithm == "x25519-mlkem768"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_mlkem768_b64: Option<String>,
    /// Standard Base64-encoded 32-byte Ed25519 `DPoP` verifying key (`DPK_d`, present for v3 devices).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_ed25519_b64: Option<String>,
    /// Device trust posture (`untrusted`, `trusted`, `managed`).
    pub trust_posture: String,
    /// Server-controlled hardware isolation posture (`software_only` by default).
    #[serde(default = "default_hardware_isolation_posture")]
    pub hardware_isolation_posture: String,
    /// Optional human-readable device label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Device key lifecycle status (`active`, `revoked`).
    pub status: String,
    /// Enrollment timestamp.
    pub enrolled_at: DateTime<Utc>,
    /// Optional revocation timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Device list wrapper returned by `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceListDto {
    /// Registered devices owned by the authenticated user.
    pub devices: Vec<DeviceKeyDto>,
    /// Next pagination offset when additional devices exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    /// Indicates whether the server truncated this page and more devices remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// Device revocation acknowledgement returned by `POST /v1/devices/{device_id}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevokeDto {
    /// Revoked device identifier.
    pub device_id: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Updated device status (`revoked`).
    pub status: String,
    /// Revocation timestamp.
    pub revoked_at: DateTime<Utc>,
    /// Number of wrapped key envelopes cascade-revoked for this device.
    pub revoked_envelopes: u64,
    /// Sorted, deduplicated workspace IDs whose active `WKEK` manifest epoch was atomically
    /// marked stale because this device held a manifest envelope at `current_key_version`.
    #[serde(default)]
    pub affected_stale_workspace_ids: Vec<String>,
}

/// Client-wrapped key envelope submitted to `veil-server` create/share/rotate endpoints.
///
/// Redacts ciphertext, KEM ciphertext, nonce, tag, ephemeral key, and AAD fields in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct WrappedEnvelopeInputDto {
    /// Target recipient user identifier.
    pub recipient_user_id: String,
    /// Target recipient device identifier.
    pub recipient_device_id: String,
    /// Monotonic key version (`>= 1`).
    pub key_version: u32,
    /// Canonical key-wrapping algorithm string.
    pub wrap_algorithm: String,
    /// Canonical payload AEAD cipher suite string.
    pub payload_cipher_suite: String,
    /// Standard Base64-encoded 32-byte ephemeral X25519 public key.
    pub ephemeral_public_key_b64: String,
    /// Standard Base64-encoded 1,088-byte ML-KEM-768 ciphertext
    /// (present iff `wrap_algorithm` is a hybrid `x25519-mlkem768-*` suite).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ciphertext_b64: Option<String>,
    /// Standard Base64-encoded 12-byte AEAD nonce.
    pub nonce_b64: String,
    /// Standard Base64-encoded wrapped symmetric key ciphertext body.
    pub wrapped_key_ciphertext_b64: String,
    /// Standard Base64-encoded 16-byte AEAD integrity tag.
    pub integrity_tag_b64: String,
    /// Standard Base64-encoded canonical AAD context bytes.
    pub aad_context_b64: String,
}

impl fmt::Debug for WrappedEnvelopeInputDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedEnvelopeInputDto")
            .field("recipient_user_id", &self.recipient_user_id)
            .field("recipient_device_id", &self.recipient_device_id)
            .field("key_version", &self.key_version)
            .field("wrap_algorithm", &self.wrap_algorithm)
            .field("payload_cipher_suite", &self.payload_cipher_suite)
            .field("ephemeral_public_key_b64", &"[REDACTED]")
            .field(
                "kem_ciphertext_b64",
                &self.kem_ciphertext_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("nonce_b64", &"[REDACTED]")
            .field("wrapped_key_ciphertext_b64", &"[REDACTED]")
            .field("integrity_tag_b64", &"[REDACTED]")
            .field("aad_context_b64", &"[REDACTED]")
            .finish()
    }
}

/// Wrapped key envelope returned by `veil-server` retrieval endpoints.
///
/// Redacts cryptographic envelope material in `Debug`.
#[derive(Clone, Deserialize)]
pub struct WrappedKeyEnvelopeDto {
    /// Unique envelope identifier.
    pub envelope_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Target recipient user identifier.
    pub recipient_user_id: String,
    /// Target recipient device identifier.
    pub recipient_device_id: String,
    /// Monotonic key version (`>= 1`).
    pub key_version: u32,
    /// Canonical key-wrapping algorithm string.
    pub wrap_algorithm: String,
    /// Canonical payload AEAD cipher suite string.
    pub payload_cipher_suite: String,
    /// Standard Base64-encoded 32-byte ephemeral X25519 public key.
    pub ephemeral_public_key_b64: String,
    /// Standard Base64-encoded 1,088-byte ML-KEM-768 ciphertext
    /// (present iff `wrap_algorithm` is a hybrid `x25519-mlkem768-*` suite).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ciphertext_b64: Option<String>,
    /// Standard Base64-encoded 12-byte AEAD nonce.
    pub nonce_b64: String,
    /// Standard Base64-encoded wrapped symmetric key ciphertext body.
    pub wrapped_key_ciphertext_b64: String,
    /// Standard Base64-encoded 16-byte AEAD integrity tag.
    pub integrity_tag_b64: String,
    /// Standard Base64-encoded canonical AAD context bytes.
    pub aad_context_b64: String,
    /// Lifecycle status (`active` or `revoked`).
    pub status: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Optional revocation timestamp.
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for WrappedKeyEnvelopeDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedKeyEnvelopeDto")
            .field("envelope_id", &self.envelope_id)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("recipient_user_id", &self.recipient_user_id)
            .field("recipient_device_id", &self.recipient_device_id)
            .field("key_version", &self.key_version)
            .field("wrap_algorithm", &self.wrap_algorithm)
            .field("payload_cipher_suite", &self.payload_cipher_suite)
            .field("ephemeral_public_key_b64", &"[REDACTED]")
            .field(
                "kem_ciphertext_b64",
                &self.kem_ciphertext_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("nonce_b64", &"[REDACTED]")
            .field("wrapped_key_ciphertext_b64", &"[REDACTED]")
            .field("integrity_tag_b64", &"[REDACTED]")
            .field("aad_context_b64", &"[REDACTED]")
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
}

/// Client-wrapped `O(1)` team-pool DEK (`WKEK -> DEK`) submitted to `veil-server`
/// create/rotate endpoints.
///
/// Redacts ciphertext, nonce, tag, and AAD fields in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct WorkspaceWrappedDekInputDto {
    /// Optional client-generated unique identifier (server assigns `UUIDv4` if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_dek_id: Option<Uuid>,
    /// Monotonic per-document DEK version (`>= 1`).
    pub key_version: u32,
    /// Workspace key (`WKEK`) version (`>= 1`) under which this DEK was wrapped.
    pub wk_version: u32,
    /// Canonical symmetric AEAD wrap algorithm string (`"aes-256-gcm"` or `"chacha20-poly1305"`).
    pub wrap_algorithm: String,
    /// Canonical payload AEAD cipher suite string.
    pub payload_cipher_suite: String,
    /// Standard Base64-encoded 12-byte AEAD nonce.
    pub nonce_b64: String,
    /// Standard Base64-encoded 32-byte wrapped DEK ciphertext body.
    pub wrapped_dek_ciphertext_b64: String,
    /// Standard Base64-encoded 16-byte AEAD integrity tag.
    pub integrity_tag_b64: String,
    /// Standard Base64-encoded canonical AAD context bytes.
    pub aad_context_b64: String,
}

impl fmt::Debug for WorkspaceWrappedDekInputDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceWrappedDekInputDto")
            .field("wrapped_dek_id", &self.wrapped_dek_id)
            .field("key_version", &self.key_version)
            .field("wk_version", &self.wk_version)
            .field("wrap_algorithm", &self.wrap_algorithm)
            .field("payload_cipher_suite", &self.payload_cipher_suite)
            .field("nonce_b64", &"[REDACTED]")
            .field("wrapped_dek_ciphertext_b64", &"[REDACTED]")
            .field("integrity_tag_b64", &"[REDACTED]")
            .field("aad_context_b64", &"[REDACTED]")
            .finish()
    }
}

/// Server-persisted `O(1)` team-pool wrapped DEK (`WKEK -> DEK`) returned by
/// `veil-server` retrieval endpoints.
///
/// Redacts cryptographic material in `Debug`.
#[derive(Clone, Deserialize)]
pub struct WorkspaceWrappedDekDto {
    /// Unique wrapped DEK row identifier.
    pub wrapped_dek_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Monotonic per-document DEK version (`>= 1`).
    pub key_version: u32,
    /// Workspace key (`WKEK`) version (`>= 1`) under which this DEK was wrapped.
    pub wk_version: u32,
    /// Canonical symmetric AEAD wrap algorithm string (`"aes-256-gcm"` or `"chacha20-poly1305"`).
    pub wrap_algorithm: String,
    /// Canonical payload AEAD cipher suite string.
    pub payload_cipher_suite: String,
    /// Standard Base64-encoded 12-byte AEAD nonce.
    pub nonce_b64: String,
    /// Standard Base64-encoded 32-byte wrapped DEK ciphertext body.
    pub wrapped_dek_ciphertext_b64: String,
    /// Standard Base64-encoded 16-byte AEAD integrity tag.
    pub integrity_tag_b64: String,
    /// Standard Base64-encoded canonical AAD context bytes.
    pub aad_context_b64: String,
    /// Lifecycle status (`"active"` or `"revoked"`).
    pub status: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Optional revocation timestamp.
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for WorkspaceWrappedDekDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceWrappedDekDto")
            .field("wrapped_dek_id", &self.wrapped_dek_id)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("key_version", &self.key_version)
            .field("wk_version", &self.wk_version)
            .field("wrap_algorithm", &self.wrap_algorithm)
            .field("payload_cipher_suite", &self.payload_cipher_suite)
            .field("nonce_b64", &"[REDACTED]")
            .field("wrapped_dek_ciphertext_b64", &"[REDACTED]")
            .field("integrity_tag_b64", &"[REDACTED]")
            .field("aad_context_b64", &"[REDACTED]")
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
}

/// Response returned by `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreateResourceEnvelopesResponseDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Current opaque encrypted blob identifier.
    pub current_blob_id: String,
    /// Current monotonic key version.
    pub current_key_version: u32,
    /// Opaque classification tags attached to the resource.
    pub classification_tags: Vec<String>,
    /// Count of persisted per-device wrapped envelopes (`0` when `workspace_wrapped == true`).
    pub stored_envelopes: u64,
    /// Identifiers of persisted per-device wrapped envelopes.
    pub envelope_ids: Vec<Uuid>,
    /// `true` when this resource uses `O(1)` `WKEK -> DEK` team-pool wrapping.
    #[serde(default)]
    pub workspace_wrapped: bool,
    /// Unique identifier of the stored `workspace_wrapped_dek` row (when `workspace_wrapped == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_wrapped_dek_id: Option<Uuid>,
    /// Workspace key (`WKEK`) version used to wrap the DEK (when `workspace_wrapped == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Response returned by `POST /v1/keys/exchange/session`.
///
/// Stores `retrieval_nonce` inside [`SecretText`] so it is zeroized on drop and redacted.
#[derive(Clone, Deserialize)]
pub struct CreateExchangeSessionResponseDto {
    /// Single-use ephemeral exchange session identifier.
    pub exchange_session_id: Uuid,
    /// Server-generated 256-bit anti-replay nonce bound into the signed capability claim.
    pub retrieval_nonce: SecretText,
    /// Target opaque workspace identifier.
    pub workspace_id: String,
    /// Target opaque resource identifier.
    pub resource_id: String,
    /// Target active device identifier.
    pub device_id: String,
    /// Issuance timestamp.
    pub issued_at: DateTime<Utc>,
    /// Expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for CreateExchangeSessionResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateExchangeSessionResponseDto")
            .field("exchange_session_id", &self.exchange_session_id)
            .field("retrieval_nonce", &"[REDACTED]")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("device_id", &self.device_id)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Policy-authorized response returned by `POST /v1/keys/envelopes/retrieve`.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyEnvelopeAccessResponseDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Current opaque encrypted blob identifier in blind storage.
    pub current_blob_id: String,
    /// Current monotonic resource key version.
    pub current_key_version: u32,
    /// Authorized user identifier.
    pub user_id: String,
    /// Authorized active device identifier.
    pub device_id: String,
    /// Whether TOTP MFA was verified.
    pub totp_verified: bool,
    /// TOTP step-up verification timestamp.
    pub totp_verified_at: DateTime<Utc>,
    /// Active per-device wrapped key envelopes targeting `device_id`.
    pub envelopes: Vec<WrappedKeyEnvelopeDto>,
    /// Active `O(1)` `WKEK -> DEK` wrapped DEK when this resource is a team-pool document.
    #[serde(default)]
    pub workspace_wrapped_dek: Option<WorkspaceWrappedDekDto>,
    /// Authoritative current `WKEK` version (`res_workspace_manifest`) in this workspace.
    #[serde(default)]
    pub current_wk_version: Option<u32>,
    /// Workspace `WKEK` epoch freshness status (`"active"` or `"stale"`), emitted on manifest
    /// retrievals and member non-manifest retrievals and omitted for non-member resource-only guests.
    #[serde(default)]
    pub wkek_epoch_status: Option<String>,
    /// Earliest revocation reason that transitioned the workspace `WKEK` epoch to `"stale"`
    /// (`"DEVICE_REVOKED"`, `"ACCOUNT_REVOKED"`, `"MEMBER_ROLE_REVOKED"`, or `"ENVELOPE_REVOKED"`).
    #[serde(default)]
    pub wkek_stale_reason: Option<String>,
    /// UTC timestamp of the earliest revocation that marked the workspace `WKEK` epoch stale.
    #[serde(default)]
    pub wkek_stale_since: Option<DateTime<Utc>>,
    /// Server Ed25519-signed capability claim.
    pub capability_claim: SignedCapabilityClaimDto,
    /// Distinct opaque user IDs holding active, non-revoked envelopes at `current_key_version`
    /// (populated by `veil-server` only when the caller holds `Editable` + `KeyRotate` capability).
    #[serde(default)]
    pub active_recipient_user_ids: Vec<String>,
    /// Non-secret aggregate flag emitted by `veil-server` on workspace manifest retrievals
    /// indicating whether EVERY active WKEK envelope at `current_key_version` uses Post-Quantum
    /// Hybrid `x25519-mlkem768-*` wrapping (`Some(true)`) or at least one active classical
    /// envelope remains (`Some(false)`).
    #[serde(default)]
    pub all_active_envelopes_pq_hybrid: Option<bool>,
}

impl KeyEnvelopeAccessResponseDto {
    /// Returns `true` iff the server reported a `"stale"` workspace `WKEK` epoch.
    #[must_use]
    pub fn is_wkek_stale(&self) -> bool {
        self.wkek_epoch_status.as_deref() == Some(WKEK_EPOCH_STATUS_STALE)
    }

    /// Returns `true` iff this response is for a workspace manifest and the server populated
    /// `active_recipient_user_ids`, proving the caller holds `Editable` + `KeyRotate` access.
    #[must_use]
    pub fn caller_can_rotate_wkek(&self) -> bool {
        is_workspace_manifest_resource_id(&self.resource_id)
            && !self.active_recipient_user_ids.is_empty()
    }
}

/// Response returned by `POST /v1/keys/rotate`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KeyRotateResponseDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Updated opaque blob identifier.
    pub current_blob_id: String,
    /// Advanced monotonic key version.
    pub current_key_version: u32,
    /// Number of superseded per-device wrapped envelopes revoked.
    pub revoked_previous_envelopes: u64,
    /// Number of newly persisted per-device wrapped envelopes.
    pub stored_new_envelopes: u64,
    /// Number of superseded `workspace_wrapped_deks` rows revoked (when rotating a team-pool doc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_previous_workspace_wrapped_deks: Option<u64>,
    /// Identifier of the newly stored `workspace_wrapped_dek` row (when rotating a team-pool doc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_wrapped_dek_id: Option<Uuid>,
    /// Workspace key (`WKEK`) version bound to the newly stored `workspace_wrapped_dek`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
    /// Rotation timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Workspace RBAC role assignment item returned by `GET /v1/policies/{workspace_id}/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRoleAssignmentDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Optional resource scope (absent for workspace-wide membership roles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Target user identifier.
    pub user_id: String,
    /// Workspace role (`owner`, `admin`, `editor`, or `viewer`).
    pub role: String,
    /// User identifier of the administrator/owner who granted the role.
    pub granted_by: String,
    /// Role grant timestamp.
    pub granted_at: DateTime<Utc>,
    /// Optional revocation timestamp (present when `include_revoked=true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Response returned by `GET /v1/policies/{workspace_id}/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRolesListDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Role assignments in the workspace.
    pub roles: Vec<WorkspaceRoleAssignmentDto>,
}

/// Response returned by `POST /v1/policies/{workspace_id}/roles/revoke` and
/// `DELETE /v1/policies/{workspace_id}/roles/{user_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleRevokeResponseDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Optional resource scope that was revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Target user identifier whose role was revoked.
    pub user_id: String,
    /// Whether an active role assignment was revoked.
    pub revoked: bool,
    /// Count of wrapped key envelopes cascade-revoked in scope.
    pub revoked_envelopes: u64,
}

/// Response returned by `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/share`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ShareResourceEnvelopesResponseDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Resource key version shared.
    pub key_version: u32,
    /// Number of newly stored recipient envelopes.
    pub shared_envelopes: u64,
    /// Identifiers of newly stored recipient envelopes.
    pub envelope_ids: Vec<Uuid>,
}

/// Active device public key item returned by `GET /v1/users/{user_id}/devices/public-keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDevicePublicKeyDto {
    /// Opaque device identifier.
    pub device_id: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Standard Base64-encoded 32-byte X25519 public key.
    pub public_key_b64: String,
    /// Asymmetric algorithm (`x25519` or `x25519-mlkem768`).
    pub algorithm: String,
    /// Standard Base64-encoded 1,184-byte FIPS 203 ML-KEM-768 encapsulation key
    /// (present iff `algorithm == "x25519-mlkem768"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_mlkem768_b64: Option<String>,
    /// Standard Base64-encoded 32-byte Ed25519 `DPoP` verifying key (`DPK_d`, present for v3 devices).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_ed25519_b64: Option<String>,
    /// Device trust posture.
    pub trust_posture: String,
    /// Server-controlled hardware isolation posture (`software_only` by default).
    #[serde(default = "default_hardware_isolation_posture")]
    pub hardware_isolation_posture: String,
    /// Device status (`active`).
    pub status: String,
    /// Enrollment timestamp.
    pub enrolled_at: DateTime<Utc>,
}

/// Response returned by `GET /v1/users/{user_id}/devices/public-keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDevicePublicKeysResponseDto {
    /// Target user identifier.
    pub user_id: String,
    /// Active registered device public keys for `user_id`.
    pub devices: Vec<UserDevicePublicKeyDto>,
    /// Next pagination offset when additional active devices exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    /// Indicates whether the server truncated this page and more devices remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// Inline Ed25519 self-proof-of-possession material sent on `POST /v1/devices/enroll`
/// for Keystore v3 devices (ADR-005 §3.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSelfPopProof<'a> {
    /// Standard Base64-encoded 32-byte Ed25519 `DPoP` verifying key (`DPK_d`).
    pub public_key_ed25519_b64: &'a str,
    /// UTC Unix timestamp (seconds) bound into the binary self-PoP transcript.
    pub ts_unix_secs: i64,
    /// Standard Base64-encoded 16-byte random nonce bound into the binary self-PoP transcript.
    pub nonce_b64: &'a str,
    /// Standard Base64-encoded 64-byte Ed25519 signature over the canonical self-PoP transcript.
    pub sig_b64: &'a str,
}

// ---------------------------------------------------------------------------
// Private Request DTOs & Error Envelope
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct AuthCredentialsPayload<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
struct RefreshTokenPayload<'a> {
    refresh_token: &'a str,
}

#[derive(Serialize)]
struct TotpEnrollPayload<'a> {
    current_password: &'a str,
}

#[derive(Serialize)]
struct TotpCodePayload<'a> {
    code: &'a str,
}

#[derive(Serialize)]
struct DeviceEnrollPayload<'a> {
    device_id: &'a str,
    public_key_b64: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    algorithm: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_mlkem768_b64: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_ed25519_b64: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_self_pop_ts_unix_secs: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_self_pop_nonce_b64: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_self_pop_sig_b64: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
}

#[derive(Serialize)]
struct CreateResourceEnvelopesPayload<'a> {
    current_blob_id: &'a str,
    key_version: u32,
    classification_tags: &'a [String],
    device_id: &'a str,
    envelopes: &'a [WrappedEnvelopeInputDto],
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_wrapped_dek: Option<&'a WorkspaceWrappedDekInputDto>,
}

#[derive(Serialize)]
struct CreateExchangeSessionPayload<'a> {
    workspace_id: &'a str,
    resource_id: &'a str,
    device_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_mode: Option<CapabilityAccessMode>,
}

#[derive(Serialize)]
struct RetrieveEnvelopesPayload<'a> {
    workspace_id: &'a str,
    resource_id: &'a str,
    device_id: &'a str,
    exchange_session_id: Uuid,
    retrieval_nonce: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_mode: Option<CapabilityAccessMode>,
}

#[derive(Serialize)]
struct KeyRotatePayload<'a> {
    workspace_id: &'a str,
    resource_id: &'a str,
    new_blob_id: &'a str,
    new_key_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_current_key_version: Option<u32>,
    device_id: &'a str,
    envelopes: &'a [WrappedEnvelopeInputDto],
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_wrapped_dek: Option<&'a WorkspaceWrappedDekInputDto>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    require_pq: bool,
}

#[derive(Serialize)]
struct ShareResourceEnvelopesPayload<'a> {
    device_id: &'a str,
    envelopes: &'a [WrappedEnvelopeInputDto],
}

#[derive(Serialize)]
struct AssignWorkspaceRolePayload<'a> {
    user_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<&'a str>,
    role: &'a str,
}

#[derive(Serialize)]
struct RevokeWorkspaceRolePayload<'a> {
    user_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    workspace_only: bool,
}

#[derive(Deserialize)]
struct ServerErrorEnvelope {
    error: ServerErrorBody,
}

#[derive(Deserialize)]
struct ServerErrorBody {
    code: String,
    message: String,
    #[serde(default)]
    retry_after_seconds: Option<u64>,
    #[serde(default)]
    server_time_utc: Option<DateTime<Utc>>,
}

#[derive(Clone)]
struct DpopAuthContext {
    device_id: DeviceId,
    keypair: SharedSecretHandle<UnlockedDeviceKeypair>,
}

impl fmt::Debug for DpopAuthContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopAuthContext")
            .field("device_id", &self.device_id)
            .field("keypair", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// HTTP Client
// ---------------------------------------------------------------------------

/// Async HTTP client for the Veil Orchestration Server.
///
/// Shallow-cloning via [`Self::with_dpop_signer`] or [`Self::with_clock`] reuses the underlying
/// connection pool and shared `clock_offset_secs` skew calibration.
#[derive(Clone)]
pub struct VeilApiClient {
    base_url: String,
    http: Client,
    dpop: Option<DpopAuthContext>,
    clock: CliClock,
    clock_offset_secs: Arc<AtomicI64>,
}

impl fmt::Debug for VeilApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VeilApiClient")
            .field("base_url", &self.base_url)
            .field("dpop", &self.dpop)
            .field(
                "clock_offset_secs",
                &self.clock_offset_secs.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl VeilApiClient {
    /// Constructs a new [`VeilApiClient`] targeting `server_url`.
    ///
    /// # Transport Security
    /// - Automatic HTTP redirects are disabled (`Policy::none()`) so custom headers
    ///   (`X-Veil-Step-Up`, `X-Veil-DPoP`) and credential JSON bodies are never forwarded across redirects.
    /// - Plaintext `http://` is permitted strictly for loopback addresses (`localhost`,
    ///   `127.0.0.0/8`, `[::1]`); all remote endpoints must use `https://`.
    pub fn new(server_url: &str) -> Result<Self, CliError> {
        let normalized = validate_server_url(server_url)?;

        let http = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .redirect(RedirectPolicy::none())
            .build()
            .map_err(|err| {
                CliError::Transport(format!("failed to initialize HTTP client: {err}"))
            })?;

        Ok(Self {
            base_url: normalized,
            http,
            dpop: None,
            clock: Arc::new(Utc::now),
            clock_offset_secs: Arc::new(AtomicI64::new(0)),
        })
    }

    /// Returns a shallow clone configured to sign per-request `X-Veil-Device-Id` + `X-Veil-DPoP`
    /// proofs using `keypair` (when unlocked from a v3 keystore). Shares the connection pool
    /// and clock-skew offset calibration with `self`.
    #[must_use]
    pub fn with_dpop_signer(
        &self,
        device_id: DeviceId,
        keypair: SharedSecretHandle<UnlockedDeviceKeypair>,
    ) -> Self {
        let mut cloned = self.clone();
        cloned.dpop = Some(DpopAuthContext { device_id, keypair });
        cloned
    }

    /// Returns a shallow clone with any attached `DPoP` signer cleared.
    #[must_use]
    pub fn without_dpop_signer(&self) -> Self {
        let mut cloned = self.clone();
        cloned.dpop = None;
        cloned
    }

    /// Attaches a `DPoP` signer in place on this client handle.
    pub fn set_dpop_signer(
        &mut self,
        device_id: DeviceId,
        keypair: SharedSecretHandle<UnlockedDeviceKeypair>,
    ) {
        self.dpop = Some(DpopAuthContext { device_id, keypair });
    }

    /// Clears any attached `DPoP` signer in place on this client handle.
    pub fn clear_dpop_signer(&mut self) {
        self.dpop = None;
    }

    /// Returns a shallow clone using `clock` for `DPoP` proof timestamps and skew calibration.
    #[must_use]
    pub fn with_clock(&self, clock: CliClock) -> Self {
        let mut cloned = self.clone();
        cloned.clock = clock;
        cloned
    }

    /// Calibrates the shared client-to-server clock offset (`server_now - local_now` in seconds)
    /// from an authoritative `server_time_utc` timestamp (e.g., from `GET /v1/auth/me` or
    /// `401 DPOP_CLOCK_SKEW_EXCEEDED`).
    pub fn record_server_time_utc(&self, server_time: DateTime<Utc>) {
        let local_now = (self.clock)().timestamp();
        let offset = server_time.timestamp().saturating_sub(local_now);
        self.clock_offset_secs.store(offset, Ordering::Relaxed);
    }

    /// Returns the currently calibrated clock offset in seconds (`server_now - local_now`).
    #[must_use]
    pub fn clock_offset_secs(&self) -> i64 {
        self.clock_offset_secs.load(Ordering::Relaxed)
    }

    /// Returns the skew-adjusted UTC Unix timestamp in seconds (`local_now + clock_offset_secs`).
    #[must_use]
    pub fn now_adjusted_unix_secs(&self) -> i64 {
        (self.clock)()
            .timestamp()
            .saturating_add(self.clock_offset_secs.load(Ordering::Relaxed))
    }

    /// Returns the normalized Orchestration Server base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Registers a new user account via `POST /v1/auth/register`.
    pub async fn register(
        &self,
        email: &str,
        password: &SecretText,
    ) -> Result<AccountSummaryDto, CliError> {
        let payload = AuthCredentialsPayload {
            username: email,
            password: password.expose_secret(),
        };
        let resp = self
            .send_json(Method::POST, "/v1/auth/register", None, None, &payload)
            .await?;
        parse_json_response(resp).await
    }

    /// Authenticates via `POST /v1/auth/login`.
    pub async fn login(
        &self,
        email: &str,
        password: &SecretText,
    ) -> Result<IssuedSessionDto, CliError> {
        let payload = AuthCredentialsPayload {
            username: email,
            password: password.expose_secret(),
        };
        let resp = self
            .send_json(Method::POST, "/v1/auth/login", None, None, &payload)
            .await?;
        parse_json_response(resp).await
    }

    /// Rotates a session token pair via `POST /v1/auth/refresh`.
    ///
    /// When a v3 `DPoP` signer is attached, signs `X-Veil-Device-Id` + `X-Veil-DPoP` with
    /// empty access-token hash (`SHA-256(b"")`) and raw JSON body hash per ADR-005 §3.3.1.
    pub async fn refresh(&self, refresh_token: &SecretText) -> Result<IssuedSessionDto, CliError> {
        let payload = RefreshTokenPayload {
            refresh_token: refresh_token.expose_secret(),
        };
        let resp = self
            .send_json_with_options(
                Method::POST,
                "/v1/auth/refresh",
                &[],
                None,
                None,
                true,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Revokes the active session on the server via `POST /v1/auth/logout`.
    pub async fn logout(&self, access_token: &SecretText) -> Result<(), CliError> {
        let resp = self
            .send_empty(Method::POST, "/v1/auth/logout", Some(access_token), None)
            .await?;
        ensure_success(resp).await?;
        Ok(())
    }

    /// Revokes a session on the server via `POST /v1/auth/logout` authenticated by
    /// its refresh token (used when the short-lived access token has expired).
    pub async fn logout_with_refresh(&self, refresh_token: &SecretText) -> Result<(), CliError> {
        let payload = RefreshTokenPayload {
            refresh_token: refresh_token.expose_secret(),
        };
        let resp = self
            .send_json(Method::POST, "/v1/auth/logout", None, None, &payload)
            .await?;
        ensure_success(resp).await?;
        Ok(())
    }

    /// Retrieves active session profile metadata via `GET /v1/auth/me` and calibrates
    /// `clock_offset_secs` whenever `server_time_utc` is present.
    pub async fn me(&self, access_token: &SecretText) -> Result<SessionProfileDto, CliError> {
        let resp = self
            .send_empty(Method::GET, "/v1/auth/me", Some(access_token), None)
            .await?;
        let profile: SessionProfileDto = parse_json_response(resp).await?;
        if let Some(server_time) = profile.server_time_utc {
            self.record_server_time_utc(server_time);
        }
        Ok(profile)
    }

    /// Initiates RFC 6238 TOTP MFA enrollment via `POST /v1/auth/totp/enroll`
    /// with fresh primary-factor password verification.
    pub async fn totp_enroll(
        &self,
        access_token: &SecretText,
        current_password: &SecretText,
    ) -> Result<TotpEnrollmentDto, CliError> {
        let payload = TotpEnrollPayload {
            current_password: current_password.expose_secret(),
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/auth/totp/enroll",
                Some(access_token),
                None,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Confirms pending TOTP MFA enrollment via `POST /v1/auth/totp/confirm`.
    pub async fn totp_confirm(
        &self,
        access_token: &SecretText,
        code: &SecretText,
    ) -> Result<StepUpAssertionDto, CliError> {
        let payload = TotpCodePayload {
            code: code.expose_secret(),
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/auth/totp/confirm",
                Some(access_token),
                None,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Verifies a live RFC 6238 TOTP code via `POST /v1/auth/totp/verify` and returns
    /// a fresh session-bound step-up assertion.
    pub async fn totp_verify(
        &self,
        access_token: &SecretText,
        code: &SecretText,
    ) -> Result<StepUpAssertionDto, CliError> {
        let payload = TotpCodePayload {
            code: code.expose_secret(),
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/auth/totp/verify",
                Some(access_token),
                None,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Enrolls a client's 32-byte X25519 public key via `POST /v1/devices/enroll`
    /// using the classical `"x25519"` algorithm.
    ///
    /// For hybrid Post-Quantum enrollment (`"x25519-mlkem768"`), use
    /// [`Self::enroll_device_with_algorithm`].
    pub async fn enroll_device(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        device_id: &DeviceId,
        public_key_b64: &str,
        label: Option<&str>,
    ) -> Result<DeviceKeyDto, CliError> {
        self.enroll_device_with_algorithm(
            access_token,
            step_up_token,
            device_id,
            public_key_b64,
            None,
            None,
            label,
        )
        .await
    }

    /// Enrolls a client's device public key(s) via `POST /v1/devices/enroll`, supporting
    /// both Post-Quantum Hybrid (`"x25519-mlkem768"` + 1,184B `public_key_mlkem768_b64`)
    /// and legacy classical (`"x25519"`) devices.
    ///
    /// For Keystore v3 devices with Ed25519 `DPoP` self-PoP, use
    /// [`Self::enroll_device_with_self_pop`].
    #[allow(clippy::too_many_arguments)]
    pub async fn enroll_device_with_algorithm(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        device_id: &DeviceId,
        public_key_b64: &str,
        algorithm: Option<&str>,
        public_key_mlkem768_b64: Option<&str>,
        label: Option<&str>,
    ) -> Result<DeviceKeyDto, CliError> {
        self.enroll_device_with_self_pop(
            access_token,
            step_up_token,
            device_id,
            public_key_b64,
            algorithm,
            public_key_mlkem768_b64,
            None,
            label,
        )
        .await
    }

    /// Enrolls a client's device public key(s) and optional Keystore v3 Ed25519 `DPoP` inline
    /// self-proof-of-possession via `POST /v1/devices/enroll`.
    ///
    /// Strictly transmits ONLY public keys, `device_id`, `algorithm`, inline self-PoP fields,
    /// and optional `label`, and intentionally omits `X-Veil-DPoP` because enrollment proves
    /// possession inline via `device_self_pop_sig_b64` (ADR-005 §3.3.3).
    #[allow(clippy::too_many_arguments)]
    pub async fn enroll_device_with_self_pop(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        device_id: &DeviceId,
        public_key_b64: &str,
        algorithm: Option<&str>,
        public_key_mlkem768_b64: Option<&str>,
        self_pop: Option<DeviceSelfPopProof<'_>>,
        label: Option<&str>,
    ) -> Result<DeviceKeyDto, CliError> {
        let payload = DeviceEnrollPayload {
            device_id: device_id.as_str(),
            public_key_b64,
            algorithm,
            public_key_mlkem768_b64,
            public_key_ed25519_b64: self_pop.map(|p| p.public_key_ed25519_b64),
            device_self_pop_ts_unix_secs: self_pop.map(|p| p.ts_unix_secs),
            device_self_pop_nonce_b64: self_pop.map(|p| p.nonce_b64),
            device_self_pop_sig_b64: self_pop.map(|p| p.sig_b64),
            label,
        };
        let resp = self
            .send_json_with_options(
                Method::POST,
                "/v1/devices/enroll",
                &[],
                Some(access_token),
                step_up_token,
                false,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Lists enrolled devices for the authenticated user via `GET /v1/devices`.
    pub async fn list_devices(&self, access_token: &SecretText) -> Result<DeviceListDto, CliError> {
        self.list_devices_page(access_token, None, None).await
    }

    /// Fetches a single paginated slice of enrolled devices for the authenticated user via
    /// `GET /v1/devices`.
    pub async fn list_devices_page(
        &self,
        access_token: &SecretText,
        limit: Option<u64>,
        offset: Option<u64>,
    ) -> Result<DeviceListDto, CliError> {
        let mut query_pairs: Vec<(&str, String)> = Vec::new();
        if let Some(limit_val) = limit {
            query_pairs.push(("limit", limit_val.to_string()));
        }
        if let Some(offset_val) = offset {
            query_pairs.push(("offset", offset_val.to_string()));
        }
        let resp = self
            .send_request(
                Method::GET,
                "/v1/devices",
                &query_pairs,
                Some(access_token),
                None,
                true,
                None,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Fetches all pages of enrolled devices for the authenticated user via `GET /v1/devices`,
    /// failing closed on truncation without `next_offset`, non-advancing offsets, or exceeding
    /// [`MAX_DEVICE_KEY_PAGES`].
    pub async fn list_all_devices(
        &self,
        access_token: &SecretText,
    ) -> Result<DeviceListDto, CliError> {
        self.list_all_devices_with_bounds(access_token, None, MAX_DEVICE_KEY_PAGES)
            .await
    }

    pub(crate) async fn list_all_devices_with_bounds(
        &self,
        access_token: &SecretText,
        page_size: Option<u64>,
        max_pages: usize,
    ) -> Result<DeviceListDto, CliError> {
        if max_pages == 0 {
            return Err(CliError::Transport(
                "GET /v1/devices pagination bound max_pages must be at least 1".to_owned(),
            ));
        }

        let mut aggregated = Vec::new();
        let mut seen_device_ids = BTreeSet::new();
        let mut current_offset = 0_u64;

        for page_idx in 0..max_pages {
            let page_offset = (page_idx > 0).then_some(current_offset);
            let page = self
                .list_devices_page(access_token, page_size, page_offset)
                .await?;

            for dev in page.devices {
                if seen_device_ids.insert(dev.device_id.clone()) {
                    aggregated.push(dev);
                }
            }

            let is_truncated = page.truncated == Some(true);
            match (is_truncated, page.next_offset) {
                (false, None) => break,
                (true, None) => {
                    return Err(CliError::Transport(
                        "GET /v1/devices truncated response without providing next_offset"
                            .to_owned(),
                    ));
                }
                (_, Some(next)) => {
                    if next <= current_offset {
                        return Err(CliError::Transport(format!(
                            "GET /v1/devices returned non-advancing pagination offset {next} (current {current_offset})"
                        )));
                    }
                    if page_idx + 1 >= max_pages {
                        return Err(CliError::Transport(format!(
                            "GET /v1/devices exceeded bounded pagination limit ({max_pages} pages)"
                        )));
                    }
                    current_offset = next;
                }
            }
        }

        Ok(DeviceListDto {
            devices: aggregated,
            next_offset: None,
            truncated: None,
        })
    }

    /// Revokes an enrolled device key via `POST /v1/devices/{device_id}/revoke`.
    pub async fn revoke_device(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        device_id: &DeviceId,
    ) -> Result<DeviceRevokeDto, CliError> {
        let path = format!("/v1/devices/{}/revoke", device_id.as_str());
        let resp = self
            .send_empty(Method::POST, &path, Some(access_token), step_up_token)
            .await?;
        parse_json_response(resp).await
    }

    /// Fetches the server's public Ed25519 verifying key via `GET /v1/keys/capability-public-key`.
    pub async fn capability_public_key(&self) -> Result<CapabilityPublicKeyDto, CliError> {
        let resp = self
            .send_empty(Method::GET, "/v1/keys/capability-public-key", None, None)
            .await?;
        parse_json_response(resp).await
    }

    /// Assigns a workspace RBAC role via `POST /v1/policies/{workspace_id}/roles`
    /// (global Admin or Workspace Owner/Admin with fresh TOTP step-up).
    pub async fn assign_workspace_role(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
        role: &str,
    ) -> Result<(), CliError> {
        self.assign_role_scoped(
            access_token,
            step_up_token,
            workspace_id,
            None,
            user_id,
            role,
        )
        .await
    }

    /// Assigns a resource-scoped RBAC role (`viewer` / `editor`) via
    /// `POST /v1/policies/{workspace_id}/roles` with `resource_id` set
    /// (global Admin or Workspace Owner/Admin with fresh TOTP step-up).
    #[allow(clippy::too_many_arguments)]
    pub async fn assign_resource_role(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        user_id: &UserId,
        role: &str,
    ) -> Result<(), CliError> {
        self.assign_role_scoped(
            access_token,
            step_up_token,
            workspace_id,
            Some(resource_id),
            user_id,
            role,
        )
        .await
    }

    async fn assign_role_scoped(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        user_id: &UserId,
        role: &str,
    ) -> Result<(), CliError> {
        let path = format!("/v1/policies/{}/roles", workspace_id.as_str());
        let payload = AssignWorkspaceRolePayload {
            user_id: user_id.as_str(),
            resource_id: resource_id.map(ResourceId::as_str),
            role,
        };
        let resp = self
            .send_json(
                Method::POST,
                &path,
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        ensure_success(resp).await?;
        Ok(())
    }

    /// Lists workspace RBAC role assignments via `GET /v1/policies/{workspace_id}/roles`
    /// (global Admin or Workspace Owner/Admin with fresh TOTP step-up).
    pub async fn list_workspace_roles(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        include_revoked: bool,
    ) -> Result<WorkspaceRolesListDto, CliError> {
        let path = format!("/v1/policies/{}/roles", workspace_id.as_str());
        let query_pairs = [(
            "include_revoked",
            if include_revoked { "true" } else { "false" }.to_owned(),
        )];
        let resp = self
            .send_request(
                Method::GET,
                &path,
                &query_pairs,
                Some(access_token),
                step_up_token,
                true,
                None,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Revokes a user's workspace (or resource-scoped) RBAC role and cascade-revokes their
    /// wrapped key envelopes via `POST /v1/policies/{workspace_id}/roles/revoke`.
    pub async fn revoke_workspace_role(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
        resource_id: Option<&ResourceId>,
    ) -> Result<RoleRevokeResponseDto, CliError> {
        let path = format!("/v1/policies/{}/roles/revoke", workspace_id.as_str());
        let payload = RevokeWorkspaceRolePayload {
            user_id: user_id.as_str(),
            resource_id: resource_id.map(ResourceId::as_str),
            workspace_only: false,
        };
        let resp = self
            .send_json(
                Method::POST,
                &path,
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Revokes ONLY a user's workspace-level (`resource_id = None`) RBAC role and manifest
    /// envelopes via `POST /v1/policies/{workspace_id}/roles/revoke` with `workspace_only: true`,
    /// preserving any independent resource-scoped role bindings and restricted-document envelopes.
    pub async fn revoke_workspace_level_role_only(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
    ) -> Result<RoleRevokeResponseDto, CliError> {
        let path = format!("/v1/policies/{}/roles/revoke", workspace_id.as_str());
        let payload = RevokeWorkspaceRolePayload {
            user_id: user_id.as_str(),
            resource_id: None,
            workspace_only: true,
        };
        let resp = self
            .send_json(
                Method::POST,
                &path,
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Publishes an opaque resource and initial per-device wrapped key envelopes via
    /// `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_resource_envelopes(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        current_blob_id: &str,
        key_version: u32,
        classification_tags: &[String],
        device_id: &DeviceId,
        envelopes: &[WrappedEnvelopeInputDto],
    ) -> Result<CreateResourceEnvelopesResponseDto, CliError> {
        let path = format!(
            "/v1/workspaces/{}/resources/{}/envelopes",
            workspace_id.as_str(),
            resource_id.as_str()
        );
        let payload = CreateResourceEnvelopesPayload {
            current_blob_id,
            key_version,
            classification_tags,
            device_id: device_id.as_str(),
            envelopes,
            workspace_wrapped_dek: None,
        };
        let resp = self
            .send_json(
                Method::POST,
                &path,
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Publishes an opaque team-pool resource with a single `O(1)` `WKEK -> DEK` wrapped key via
    /// `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_workspace_wrapped_resource(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        current_blob_id: &str,
        key_version: u32,
        classification_tags: &[String],
        device_id: &DeviceId,
        workspace_wrapped_dek: &WorkspaceWrappedDekInputDto,
    ) -> Result<CreateResourceEnvelopesResponseDto, CliError> {
        let path = format!(
            "/v1/workspaces/{}/resources/{}/envelopes",
            workspace_id.as_str(),
            resource_id.as_str()
        );
        let payload = CreateResourceEnvelopesPayload {
            current_blob_id,
            key_version,
            classification_tags,
            device_id: device_id.as_str(),
            envelopes: &[],
            workspace_wrapped_dek: Some(workspace_wrapped_dek),
        };
        let resp = self
            .send_json(
                Method::POST,
                &path,
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Negotiates a single-use ephemeral key-exchange session via `POST /v1/keys/exchange/session`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_exchange_session(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        device_id: &DeviceId,
        access_mode: Option<CapabilityAccessMode>,
    ) -> Result<CreateExchangeSessionResponseDto, CliError> {
        let payload = CreateExchangeSessionPayload {
            workspace_id: workspace_id.as_str(),
            resource_id: resource_id.as_str(),
            device_id: device_id.as_str(),
            access_mode,
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/keys/exchange/session",
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Consumes a single-use ephemeral exchange session to retrieve policy-checked
    /// wrapped key envelopes and an Ed25519 `SignedCapabilityClaim` via
    /// `POST /v1/keys/envelopes/retrieve`.
    #[allow(clippy::too_many_arguments)]
    pub async fn retrieve_key_envelopes(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        device_id: &DeviceId,
        exchange_session_id: Uuid,
        retrieval_nonce: &SecretText,
        access_mode: Option<CapabilityAccessMode>,
    ) -> Result<KeyEnvelopeAccessResponseDto, CliError> {
        let payload = RetrieveEnvelopesPayload {
            workspace_id: workspace_id.as_str(),
            resource_id: resource_id.as_str(),
            device_id: device_id.as_str(),
            exchange_session_id,
            retrieval_nonce: retrieval_nonce.expose_secret(),
            access_mode,
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/keys/envelopes/retrieve",
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Publishes rotated per-device wrapped key envelopes and advances `current_key_version` via
    /// `POST /v1/keys/rotate`.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_keys(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: &str,
        new_key_version: u32,
        device_id: &DeviceId,
        envelopes: &[WrappedEnvelopeInputDto],
    ) -> Result<KeyRotateResponseDto, CliError> {
        self.rotate_keys_checked(
            access_token,
            step_up_token,
            workspace_id,
            resource_id,
            new_blob_id,
            new_key_version,
            None,
            device_id,
            envelopes,
        )
        .await
    }

    /// Publishes rotated per-device wrapped key envelopes with optional optimistic-concurrency
    /// `expected_current_key_version` check via `POST /v1/keys/rotate`.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_keys_checked(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: &str,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        device_id: &DeviceId,
        envelopes: &[WrappedEnvelopeInputDto],
    ) -> Result<KeyRotateResponseDto, CliError> {
        self.rotate_keys_checked_with_options(
            access_token,
            step_up_token,
            workspace_id,
            resource_id,
            new_blob_id,
            new_key_version,
            expected_current_key_version,
            device_id,
            envelopes,
            false,
        )
        .await
    }

    /// Publishes rotated per-device wrapped key envelopes with optional optimistic-concurrency
    /// `expected_current_key_version` check and optional strict Post-Quantum (`require_pq`)
    /// enforcement via `POST /v1/keys/rotate`.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_keys_checked_with_options(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: &str,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        device_id: &DeviceId,
        envelopes: &[WrappedEnvelopeInputDto],
        require_pq: bool,
    ) -> Result<KeyRotateResponseDto, CliError> {
        let payload = KeyRotatePayload {
            workspace_id: workspace_id.as_str(),
            resource_id: resource_id.as_str(),
            new_blob_id,
            new_key_version,
            expected_current_key_version,
            device_id: device_id.as_str(),
            envelopes,
            workspace_wrapped_dek: None,
            require_pq,
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/keys/rotate",
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Publishes a rotated `O(1)` team-pool `WKEK -> DEK` wrapped key and advances
    /// `current_key_version` via `POST /v1/keys/rotate`.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_workspace_wrapped_dek(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: &str,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        device_id: &DeviceId,
        workspace_wrapped_dek: &WorkspaceWrappedDekInputDto,
    ) -> Result<KeyRotateResponseDto, CliError> {
        let payload = KeyRotatePayload {
            workspace_id: workspace_id.as_str(),
            resource_id: resource_id.as_str(),
            new_blob_id,
            new_key_version,
            expected_current_key_version,
            device_id: device_id.as_str(),
            envelopes: &[],
            workspace_wrapped_dek: Some(workspace_wrapped_dek),
            require_pq: false,
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/keys/rotate",
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Fetches active registered X25519/PQ device public keys for `target_user_id` via
    /// `GET /v1/users/{user_id}/devices/public-keys`.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_user_device_public_keys(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        target_user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        caller_device_id: &DeviceId,
    ) -> Result<UserDevicePublicKeysResponseDto, CliError> {
        self.get_user_device_public_keys_page(
            access_token,
            step_up_token,
            target_user_id,
            workspace_id,
            resource_id,
            caller_device_id,
            None,
            None,
        )
        .await
    }

    /// Fetches a single paginated slice of active registered device public keys for
    /// `target_user_id` via `GET /v1/users/{user_id}/devices/public-keys`.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_user_device_public_keys_page(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        target_user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        caller_device_id: &DeviceId,
        limit: Option<u64>,
        offset: Option<u64>,
    ) -> Result<UserDevicePublicKeysResponseDto, CliError> {
        let path = format!("/v1/users/{}/devices/public-keys", target_user_id.as_str());
        let mut query_pairs: Vec<(&str, String)> = vec![
            ("workspace_id", workspace_id.as_str().to_owned()),
            ("device_id", caller_device_id.as_str().to_owned()),
        ];
        if let Some(res_id) = resource_id {
            query_pairs.push(("resource_id", res_id.as_str().to_owned()));
        }
        if let Some(limit_val) = limit {
            query_pairs.push(("limit", limit_val.to_string()));
        }
        if let Some(offset_val) = offset {
            query_pairs.push(("offset", offset_val.to_string()));
        }

        let resp = self
            .send_request(
                Method::GET,
                &path,
                &query_pairs,
                Some(access_token),
                step_up_token,
                true,
                None,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Fetches all pages of active registered device public keys for `target_user_id` via
    /// `GET /v1/users/{user_id}/devices/public-keys`, failing closed on mismatched `user_id`,
    /// truncation without `next_offset`, non-advancing offsets, or exceeding
    /// [`MAX_DEVICE_KEY_PAGES`].
    #[allow(clippy::too_many_arguments)]
    pub async fn get_all_user_device_public_keys(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        target_user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        caller_device_id: &DeviceId,
    ) -> Result<UserDevicePublicKeysResponseDto, CliError> {
        self.get_all_user_device_public_keys_with_bounds(
            access_token,
            step_up_token,
            target_user_id,
            workspace_id,
            resource_id,
            caller_device_id,
            None,
            MAX_DEVICE_KEY_PAGES,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn get_all_user_device_public_keys_with_bounds(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        target_user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        caller_device_id: &DeviceId,
        page_size: Option<u64>,
        max_pages: usize,
    ) -> Result<UserDevicePublicKeysResponseDto, CliError> {
        if max_pages == 0 {
            return Err(CliError::Transport(
                "GET /v1/users/{user_id}/devices/public-keys pagination bound max_pages must be at least 1"
                    .to_owned(),
            ));
        }

        let mut aggregated = Vec::new();
        let mut seen_device_ids = BTreeSet::new();
        let mut current_offset = 0_u64;

        for page_idx in 0..max_pages {
            let page_offset = (page_idx > 0).then_some(current_offset);
            let page = self
                .get_user_device_public_keys_page(
                    access_token,
                    step_up_token,
                    target_user_id,
                    workspace_id,
                    resource_id,
                    caller_device_id,
                    page_size,
                    page_offset,
                )
                .await?;

            if page.user_id != target_user_id.as_str() {
                return Err(CliError::Transport(format!(
                    "key directory returned mismatched user_id `{}` when querying `{target_user_id}`",
                    page.user_id
                )));
            }

            for dev in page.devices {
                if dev.user_id != target_user_id.as_str() {
                    return Err(CliError::Transport(format!(
                        "key directory returned device `{}` owned by `{}` when querying `{target_user_id}`",
                        dev.device_id, dev.user_id
                    )));
                }
                if seen_device_ids.insert(dev.device_id.clone()) {
                    aggregated.push(dev);
                }
            }

            let is_truncated = page.truncated == Some(true);
            match (is_truncated, page.next_offset) {
                (false, None) => break,
                (true, None) => {
                    return Err(CliError::Transport(format!(
                        "key directory truncated device keys for `{target_user_id}` without providing next_offset"
                    )));
                }
                (_, Some(next)) => {
                    if next <= current_offset {
                        return Err(CliError::Transport(format!(
                            "key directory returned non-advancing pagination offset {next} (current {current_offset}) for `{target_user_id}`"
                        )));
                    }
                    if page_idx + 1 >= max_pages {
                        return Err(CliError::Transport(format!(
                            "key directory for `{target_user_id}` exceeded bounded pagination limit ({max_pages} pages)"
                        )));
                    }
                    current_offset = next;
                }
            }
        }

        Ok(UserDevicePublicKeysResponseDto {
            user_id: target_user_id.as_str().to_owned(),
            devices: aggregated,
            next_offset: None,
            truncated: None,
        })
    }

    /// Publishes client-rewrapped envelopes for additional recipients via
    /// `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/share`.
    pub async fn share_resource_envelopes(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        caller_device_id: &DeviceId,
        envelopes: &[WrappedEnvelopeInputDto],
    ) -> Result<ShareResourceEnvelopesResponseDto, CliError> {
        let path = format!(
            "/v1/workspaces/{}/resources/{}/share",
            workspace_id.as_str(),
            resource_id.as_str()
        );
        let payload = ShareResourceEnvelopesPayload {
            device_id: caller_device_id.as_str(),
            envelopes,
        };
        let resp = self
            .send_json(
                Method::POST,
                &path,
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    async fn send_empty(
        &self,
        method: Method,
        path: &str,
        access_token: Option<&SecretText>,
        step_up_token: Option<&SecretText>,
    ) -> Result<Response, CliError> {
        let attach_dpop = access_token.is_some();
        self.send_request(
            method,
            path,
            &[],
            access_token,
            step_up_token,
            attach_dpop,
            None,
        )
        .await
    }

    async fn send_json<T: Serialize>(
        &self,
        method: Method,
        path: &str,
        access_token: Option<&SecretText>,
        step_up_token: Option<&SecretText>,
        payload: &T,
    ) -> Result<Response, CliError> {
        let attach_dpop = access_token.is_some();
        self.send_json_with_options(
            method,
            path,
            &[],
            access_token,
            step_up_token,
            attach_dpop,
            payload,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_json_with_options<T: Serialize>(
        &self,
        method: Method,
        path: &str,
        query_pairs: &[(&str, String)],
        access_token: Option<&SecretText>,
        step_up_token: Option<&SecretText>,
        attach_dpop: bool,
        payload: &T,
    ) -> Result<Response, CliError> {
        let body_bytes = Zeroizing::new(serde_json::to_vec(payload).map_err(|_| {
            CliError::Serialization(format!("failed to encode request body for {path}"))
        })?);
        self.send_request(
            method,
            path,
            query_pairs,
            access_token,
            step_up_token,
            attach_dpop,
            Some(body_bytes),
        )
        .await
    }

    /// Unified HTTP transport pipeline used by EVERY endpoint on [`VeilApiClient`].
    ///
    /// Guarantees:
    /// - Exact RFC 3986 path+query canonicalization via [`canonicalize_dpop_query_pairs`] and
    ///   [`canonicalize_dpop_path_and_query`] so the transmitted URL and signed `DPoP` transcript
    ///   match `veil-server` byte-for-byte.
    /// - Uniform `X-Veil-Device-Id` + `X-Veil-DPoP` signing whenever `attach_dpop` is `true`
    ///   and a v3 signing keypair is attached (marking `Authorization`, `X-Veil-Step-Up`, and
    ///   `X-Veil-DPoP` as sensitive headers).
    /// - Automatic single-retry clock-skew calibration on `401 DPOP_CLOCK_SKEW_EXCEEDED` using
    ///   `ServerErrorBody.server_time_utc` (or HTTP `Date` fallback).
    #[allow(clippy::too_many_arguments)]
    async fn send_request(
        &self,
        method: Method,
        path: &str,
        query_pairs: &[(&str, String)],
        access_token: Option<&SecretText>,
        step_up_token: Option<&SecretText>,
        attach_dpop: bool,
        json_body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Response, CliError> {
        let canonical_query = if query_pairs.is_empty() {
            String::new()
        } else {
            let borrowed: Vec<(&str, &str)> =
                query_pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            canonicalize_dpop_query_pairs(&borrowed)
        };
        let raw_query_opt = (!canonical_query.is_empty()).then_some(canonical_query.as_str());
        let canonical_target = canonicalize_dpop_path_and_query(path, raw_query_opt)?;
        let url = format!("{}{canonical_target}", self.base_url);

        let body_slice: &[u8] = json_body.as_deref().map_or(b"", Vec::as_slice);

        for attempt in 0..2u8 {
            let mut headers = build_auth_headers(access_token, step_up_token)?;
            if json_body.is_some() {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }

            let dpop_attached = if attach_dpop {
                self.maybe_attach_dpop_headers(
                    &mut headers,
                    method.as_str(),
                    &canonical_target,
                    access_token,
                    step_up_token,
                    body_slice,
                )?
            } else {
                false
            };

            let mut req = self.http.request(method.clone(), &url).headers(headers);
            if let Some(ref body) = json_body {
                req = req.body(body.as_slice().to_vec());
            }

            let resp = req
                .send()
                .await
                .map_err(|err| sanitize_reqwest_error(path, &err))?;

            tracing::debug!(
                method = %method,
                path = path,
                status = resp.status().as_u16(),
                "received server response"
            );

            if attempt == 0 && dpop_attached && resp.status() == StatusCode::UNAUTHORIZED {
                let status = resp.status().as_u16();
                let fallback_reason = resp
                    .status()
                    .canonical_reason()
                    .unwrap_or("request failed")
                    .to_owned();
                let date_header_time = resp
                    .headers()
                    .get(header::DATE)
                    .and_then(|val| val.to_str().ok())
                    .and_then(|raw| DateTime::parse_from_rfc2822(raw.trim()).ok())
                    .map(|dt| dt.with_timezone(&Utc));

                let Ok(bytes) =
                    read_bounded_response_bytes(resp, MAX_API_ERROR_RESPONSE_BYTES).await
                else {
                    return Err(CliError::Server {
                        status,
                        code: "HTTP_ERROR".to_owned(),
                        message: fallback_reason,
                        retry_after_seconds: None,
                    });
                };

                if let Ok(env) = serde_json::from_slice::<ServerErrorEnvelope>(bytes.as_slice()) {
                    if env.error.code == "DPOP_CLOCK_SKEW_EXCEEDED"
                        && let Some(server_time) = env.error.server_time_utc.or(date_header_time)
                    {
                        self.record_server_time_utc(server_time);
                        continue;
                    }
                    return Err(CliError::Server {
                        status,
                        code: env.error.code,
                        message: env.error.message,
                        retry_after_seconds: env.error.retry_after_seconds,
                    });
                }

                return Err(CliError::Server {
                    status,
                    code: "HTTP_ERROR".to_owned(),
                    message: fallback_reason,
                    retry_after_seconds: None,
                });
            }

            return Ok(resp);
        }

        Err(CliError::Transport(format!(
            "request retry loop exhausted while calling {path}"
        )))
    }

    fn maybe_attach_dpop_headers(
        &self,
        headers: &mut HeaderMap,
        method: &str,
        canonical_target: &str,
        access_token: Option<&SecretText>,
        step_up_token: Option<&SecretText>,
        raw_body: &[u8],
    ) -> Result<bool, CliError> {
        let Some(ref dpop) = self.dpop else {
            return Ok(false);
        };

        let raw_access_token: &[u8] = access_token.map_or(b"", |t| {
            t.expose_secret()
                .trim_matches(|c| c == ' ' || c == '\t')
                .as_bytes()
        });
        let raw_step_up_token: &[u8] = step_up_token.map_or(b"", |t| {
            t.expose_secret()
                .trim_matches(|c| c == ' ' || c == '\t')
                .as_bytes()
        });

        let ts_unix_secs = self.now_adjusted_unix_secs().max(0);
        let ts_ascii = ts_unix_secs.to_string();
        let mut nonce = [0u8; DPOP_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let nonce_b64url = encode_b64url_nopad(&nonce);

        let maybe_proof: Result<Option<Zeroizing<String>>, CliError> =
            dpop.keypair.with_lock(|kp| {
                if kp.is_purged() {
                    return Err(CliError::Crypto(CryptoError::SecretPurged));
                }
                if !kp.has_signing_key() {
                    // Legacy v1/v2 keystore without an Ed25519 DPoP signing key: omit headers
                    // so Phase 1/2 rolling upgrades remain backward-compatible.
                    return Ok(None);
                }

                let transcript = build_http_dpop_transcript(
                    method,
                    canonical_target,
                    dpop.device_id.as_str(),
                    &ts_ascii,
                    &nonce_b64url,
                    raw_access_token,
                    raw_step_up_token,
                    raw_body,
                );
                let signature = kp.sign_ed25519(&transcript)?;
                let proof = format_dpop_proof_header(ts_unix_secs, &nonce, &signature)?;
                Ok(Some(Zeroizing::new(proof)))
            });

        let Some(proof) = maybe_proof? else {
            return Ok(false);
        };

        let device_id_val = HeaderValue::from_str(dpop.device_id.as_str()).map_err(|_| {
            CliError::InvalidInput("device_id contains invalid HTTP header characters".to_owned())
        })?;
        let mut dpop_val = HeaderValue::from_str(proof.as_str()).map_err(|_| {
            CliError::InvalidInput("DPoP proof contains invalid HTTP header characters".to_owned())
        })?;
        dpop_val.set_sensitive(true);

        headers.insert(HeaderName::from_static(DEVICE_ID_HEADER), device_id_val);
        headers.insert(HeaderName::from_static(DPOP_HEADER), dpop_val);
        Ok(true)
    }
}

fn build_auth_headers(
    access_token: Option<&SecretText>,
    step_up_token: Option<&SecretText>,
) -> Result<HeaderMap, CliError> {
    let mut headers = HeaderMap::new();
    if let Some(tok) = access_token {
        let bearer = Zeroizing::new(format!("Bearer {}", tok.expose_secret()));
        let mut val = HeaderValue::from_str(bearer.as_str()).map_err(|_| {
            CliError::InvalidInput(
                "stored access token contains invalid header characters".to_owned(),
            )
        })?;
        val.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, val);
    }
    if let Some(step_up) = step_up_token {
        let mut val = HeaderValue::from_str(step_up.expose_secret()).map_err(|_| {
            CliError::InvalidInput(
                "stored step-up token contains invalid header characters".to_owned(),
            )
        })?;
        val.set_sensitive(true);
        headers.insert(HeaderName::from_static(STEP_UP_HEADER), val);
    }
    Ok(headers)
}

async fn ensure_success(resp: Response) -> Result<Response, CliError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    Err(parse_error_response(resp).await)
}

async fn read_bounded_response_bytes(
    mut resp: Response,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if let Some(content_len) = resp.content_length()
        && content_len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(CliError::Transport(format!(
            "server response body exceeded maximum allowed size of {max_bytes} byte(s)"
        )));
    }

    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_bytes).min(64 * 1024));
    let mut body = Zeroizing::new(Vec::with_capacity(initial_cap));

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| sanitize_reqwest_error("response body", &err))?
    {
        let remaining = max_bytes.saturating_sub(body.len());
        if chunk.len() > remaining {
            return Err(CliError::Transport(format!(
                "server response body exceeded maximum allowed size of {max_bytes} byte(s)"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(resp: Response) -> Result<T, CliError> {
    let resp = ensure_success(resp).await?;
    let bytes = read_bounded_response_bytes(resp, MAX_API_JSON_RESPONSE_BYTES).await?;
    serde_json::from_slice(bytes.as_slice()).map_err(|_| {
        CliError::Serialization("unexpected JSON structure returned by server".to_owned())
    })
}

async fn parse_error_response(resp: Response) -> CliError {
    let status = resp.status().as_u16();
    let fallback_reason = resp
        .status()
        .canonical_reason()
        .unwrap_or("request failed")
        .to_owned();

    let Ok(bytes) = read_bounded_response_bytes(resp, MAX_API_ERROR_RESPONSE_BYTES).await else {
        return CliError::Server {
            status,
            code: "HTTP_ERROR".to_owned(),
            message: fallback_reason,
            retry_after_seconds: None,
        };
    };

    if let Ok(env) = serde_json::from_slice::<ServerErrorEnvelope>(bytes.as_slice()) {
        return CliError::Server {
            status,
            code: env.error.code,
            message: env.error.message,
            retry_after_seconds: env.error.retry_after_seconds,
        };
    }

    CliError::Server {
        status,
        code: "HTTP_ERROR".to_owned(),
        message: fallback_reason,
        retry_after_seconds: None,
    }
}

fn sanitize_reqwest_error(path: &str, err: &reqwest::Error) -> CliError {
    let kind = if err.is_timeout() {
        "request timed out"
    } else if err.is_connect() {
        "connection refused or server unreachable"
    } else if err.is_request() {
        "request construction failed"
    } else {
        "network transport failed"
    };
    CliError::Transport(format!("{kind} while calling {path}"))
}

fn validate_server_url(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CliError::Config("server URL must not be empty".to_owned()));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| CliError::Config("invalid server URL syntax".to_owned()))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CliError::Config(
            "server URL must not contain embedded credentials".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CliError::Config(
            "server URL must not contain query parameters or fragments".to_owned(),
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| CliError::Config("server URL must include a host".to_owned()))?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !is_loopback_host(host) {
                return Err(CliError::Config(format!(
                    "refusing insecure plaintext http:// server URL for non-loopback host `{host}`; \
                     use https:// for remote servers (http:// is only permitted for localhost, 127.0.0.1, or [::1])"
                )));
            }
        }
        scheme => {
            return Err(CliError::Config(format!(
                "unsupported server URL scheme `{scheme}`: expected https:// (or http:// for loopback)"
            )));
        }
    }

    Ok(trimmed.to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let ip_str = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    ip_str.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_and_loopback_http_server_urls() {
        assert_eq!(
            validate_server_url("https://api.veil.example.com/").unwrap(),
            "https://api.veil.example.com"
        );
        assert_eq!(
            validate_server_url("http://127.0.0.1:8443/").unwrap(),
            "http://127.0.0.1:8443"
        );
        assert_eq!(
            validate_server_url("http://localhost:8443").unwrap(),
            "http://localhost:8443"
        );
        assert_eq!(
            validate_server_url("http://[::1]:8443").unwrap(),
            "http://[::1]:8443"
        );
    }

    #[test]
    fn rejects_remote_plaintext_http_and_malformed_server_urls() {
        assert!(validate_server_url("http://remote.example.com:8443").is_err());
        assert!(validate_server_url("http://localhost.evil.com:8443").is_err());
        assert!(validate_server_url("http://192.168.1.10:8443").is_err());
        assert!(validate_server_url("http://[2001:db8::1]:8443").is_err());
        assert!(validate_server_url("ftp://127.0.0.1:8443").is_err());
        assert!(validate_server_url("https://api.veil.example.com?foo=bar").is_err());
        assert!(validate_server_url("https://api.veil.example.com#frag").is_err());

        // Embedded credentials must be rejected without echoing them into the error message.
        let cred_err =
            validate_server_url("https://user:super_secret_pw@api.veil.example.com").unwrap_err();
        assert!(!cred_err.to_string().contains("super_secret_pw"));
    }

    #[test]
    fn device_dtos_deserialize_explicit_and_default_hardware_isolation_posture() {
        let explicit_device_json = serde_json::json!({
            "device_id": "dev_01",
            "user_id": "usr_01",
            "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "algorithm": "x25519",
            "trust_posture": "managed",
            "hardware_isolation_posture": "windows_vbs_enclave",
            "label": "Workstation",
            "status": "active",
            "enrolled_at": "2026-12-05T00:00:00Z"
        });
        let explicit_device: DeviceKeyDto = serde_json::from_value(explicit_device_json).unwrap();
        assert_eq!(
            explicit_device.hardware_isolation_posture,
            "windows_vbs_enclave"
        );

        let legacy_device_json = serde_json::json!({
            "device_id": "dev_legacy",
            "user_id": "usr_01",
            "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "algorithm": "x25519",
            "trust_posture": "trusted",
            "status": "active",
            "enrolled_at": "2026-12-05T00:00:00Z"
        });
        let legacy_device: DeviceKeyDto = serde_json::from_value(legacy_device_json).unwrap();
        assert_eq!(legacy_device.hardware_isolation_posture, "software_only");

        let explicit_pubkey_json = serde_json::json!({
            "device_id": "dev_02",
            "user_id": "usr_02",
            "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "algorithm": "x25519",
            "trust_posture": "managed",
            "hardware_isolation_posture": "apple_secure_enclave",
            "status": "active",
            "enrolled_at": "2026-12-05T00:00:00Z"
        });
        let explicit_pubkey: UserDevicePublicKeyDto =
            serde_json::from_value(explicit_pubkey_json).unwrap();
        assert_eq!(
            explicit_pubkey.hardware_isolation_posture,
            "apple_secure_enclave"
        );

        let legacy_pubkey_json = serde_json::json!({
            "device_id": "dev_legacy_pk",
            "user_id": "usr_02",
            "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "algorithm": "x25519",
            "trust_posture": "trusted",
            "status": "active",
            "enrolled_at": "2026-12-05T00:00:00Z"
        });
        let legacy_pubkey: UserDevicePublicKeyDto =
            serde_json::from_value(legacy_pubkey_json).unwrap();
        assert_eq!(legacy_pubkey.hardware_isolation_posture, "software_only");
    }

    #[tokio::test]
    async fn assign_workspace_role_omits_resource_id_and_assign_resource_role_includes_it() {
        use std::net::Ipv4Addr;
        use std::sync::{Arc, Mutex};

        use axum::http::{HeaderMap as AxumHeaderMap, StatusCode as AxumStatusCode};

        type CapturedRoleRequest = (String, Option<String>, Option<String>, serde_json::Value);

        let captured: Arc<Mutex<Vec<CapturedRoleRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let app = axum::Router::new().route(
            "/v1/policies/{workspace_id}/roles",
            axum::routing::post(
                move |axum::extract::Path(ws_id): axum::extract::Path<String>,
                      headers: AxumHeaderMap,
                      axum::Json(body): axum::Json<serde_json::Value>| {
                    let captured_clone = Arc::clone(&captured_clone);
                    async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let step_up = headers
                            .get(STEP_UP_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        captured_clone
                            .lock()
                            .unwrap()
                            .push((ws_id, auth, step_up, body));
                        (AxumStatusCode::CREATED, axum::Json(serde_json::json!({})))
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = VeilApiClient::new(&format!("http://{addr}")).unwrap();
        let access_token = SecretText::new("access-token-test");
        let step_up_token = SecretText::new("step-up-token-test");
        let ws_id = WorkspaceId::new("ws_role_test").unwrap();
        let res_id = ResourceId::new("res_doc_01").unwrap();
        let user_id = UserId::new("usr_bob").unwrap();

        client
            .assign_workspace_role(
                &access_token,
                Some(&step_up_token),
                &ws_id,
                &user_id,
                "editor",
            )
            .await
            .unwrap();

        client
            .assign_resource_role(
                &access_token,
                Some(&step_up_token),
                &ws_id,
                &res_id,
                &user_id,
                "viewer",
            )
            .await
            .unwrap();

        server_handle.abort();

        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 2);

        assert_eq!(requests[0].0, "ws_role_test");
        assert_eq!(requests[0].1.as_deref(), Some("Bearer access-token-test"));
        assert_eq!(requests[0].2.as_deref(), Some("step-up-token-test"));
        assert_eq!(
            requests[0].3,
            serde_json::json!({ "user_id": "usr_bob", "role": "editor" })
        );
        assert!(requests[0].3.get("resource_id").is_none());

        assert_eq!(requests[1].0, "ws_role_test");
        assert_eq!(requests[1].1.as_deref(), Some("Bearer access-token-test"));
        assert_eq!(requests[1].2.as_deref(), Some("step-up-token-test"));
        assert_eq!(
            requests[1].3,
            serde_json::json!({
                "user_id": "usr_bob",
                "resource_id": "res_doc_01",
                "role": "viewer"
            })
        );
    }

    #[tokio::test]
    async fn bounded_response_reader_enforces_caps_on_chunked_success_and_error_bodies() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("/ok-exact ") {
                        let body = "a".repeat(128);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.contains("/ok-oversized-content-length ") {
                        let body = "b".repeat(256);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.contains("/ok-oversized-chunked ") {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let chunk = "c".repeat(64);
                        for _ in 0..8 {
                            let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    } else if first_line.contains("/err-oversized-chunked ") {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let chunk = "e".repeat(8 * 1024);
                        for _ in 0..16 {
                            let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    }
                });
            }
        });

        let http = reqwest::Client::new();

        // Exact cap succeeds.
        let resp = http
            .get(format!("http://{addr}/ok-exact"))
            .send()
            .await
            .unwrap();
        let bytes = read_bounded_response_bytes(resp, 128).await.unwrap();
        assert_eq!(bytes.len(), 128);

        // Oversized Content-Length rejected early.
        let resp = http
            .get(format!("http://{addr}/ok-oversized-content-length"))
            .send()
            .await
            .unwrap();
        let err = read_bounded_response_bytes(resp, 128).await.unwrap_err();
        assert!(matches!(err, CliError::Transport(ref msg) if msg.contains("128 byte(s)")));

        // Oversized chunked response (no Content-Length) rejected incrementally.
        let resp = http
            .get(format!("http://{addr}/ok-oversized-chunked"))
            .send()
            .await
            .unwrap();
        assert!(resp.content_length().is_none());
        let err = read_bounded_response_bytes(resp, 128).await.unwrap_err();
        assert!(matches!(err, CliError::Transport(ref msg) if msg.contains("128 byte(s)")));

        // Oversized chunked error response (> 64 KiB) falls back cleanly to status-only CliError::Server.
        let resp = http
            .get(format!("http://{addr}/err-oversized-chunked"))
            .send()
            .await
            .unwrap();
        let err = parse_error_response(resp).await;
        assert!(matches!(
            err,
            CliError::Server {
                status: 500,
                ref code,
                ..
            } if code == "HTTP_ERROR"
        ));

        server.abort();
    }

    #[tokio::test]
    async fn get_user_device_public_keys_page_sends_pagination_params_and_deserializes_cursor() {
        use std::collections::HashMap;
        use std::net::Ipv4Addr;
        use std::sync::{Arc, Mutex};

        let seen_queries: Arc<Mutex<Vec<HashMap<String, String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_queries);

        let app = axum::Router::new().route(
            "/v1/users/{user_id}/devices/public-keys",
            axum::routing::get(
                move |axum::extract::Path(user_id): axum::extract::Path<String>,
                      axum::extract::Query(params): axum::extract::Query<
                    HashMap<String, String>,
                >| {
                    let seen_clone = Arc::clone(&seen_clone);
                    async move {
                        let offset = params
                            .get("offset")
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(0);
                        seen_clone.lock().unwrap().push(params);
                        if offset == 0 {
                            axum::Json(serde_json::json!({
                                "user_id": user_id,
                                "devices": [],
                                "next_offset": 2,
                                "truncated": true
                            }))
                        } else {
                            axum::Json(serde_json::json!({
                                "user_id": user_id,
                                "devices": []
                            }))
                        }
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = VeilApiClient::new(&format!("http://{addr}")).unwrap();
        let access_token = SecretText::new("access-token");
        let step_up_token = SecretText::new("step-up-token");
        let ws_id = WorkspaceId::new("ws_page").unwrap();
        let res_id = ResourceId::new("res_page").unwrap();
        let target_user = UserId::new("usr_bob").unwrap();
        let caller_dev = DeviceId::new("dev_alice").unwrap();

        let page1 = client
            .get_user_device_public_keys_page(
                &access_token,
                Some(&step_up_token),
                &target_user,
                &ws_id,
                Some(&res_id),
                &caller_dev,
                Some(2),
                Some(0),
            )
            .await
            .unwrap();
        assert_eq!(page1.next_offset, Some(2));
        assert_eq!(page1.truncated, Some(true));

        let page2 = client
            .get_user_device_public_keys_page(
                &access_token,
                Some(&step_up_token),
                &target_user,
                &ws_id,
                Some(&res_id),
                &caller_dev,
                Some(2),
                Some(2),
            )
            .await
            .unwrap();
        assert_eq!(page2.next_offset, None);
        assert_eq!(page2.truncated, None);

        server_handle.abort();

        let queries = seen_queries.lock().unwrap();
        assert_eq!(queries.len(), 2);
        assert_eq!(queries[0].get("limit").map(String::as_str), Some("2"));
        assert_eq!(queries[0].get("offset").map(String::as_str), Some("0"));
        assert_eq!(queries[1].get("limit").map(String::as_str), Some("2"));
        assert_eq!(queries[1].get("offset").map(String::as_str), Some("2"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn key_envelope_access_response_dto_deserializes_active_stale_and_legacy_payloads() {
        let base_claim = serde_json::json!({
            "claims": {
                "claim_id": "00000000-0000-4000-8000-000000000001",
                "workspace_id": "ws_status_unit",
                "resource_id": "res_workspace_manifest",
                "user_id": "usr_owner",
                "device_id": "dev_owner",
                "access_mode": "editable",
                "issued_at": "2026-12-13T13:50:00Z",
                "expires_at": "2026-12-13T13:55:00Z",
                "key_version": 1,
                "watermark_required": false,
                "server_key_id": "cap_ed25519_0000000000000000"
            },
            "signature_algorithm": "ed25519",
            "signature_b64": "AAAA"
        });

        // 1. Active manifest with active_recipient_user_ids populated => rotatable, not stale.
        let active_json = serde_json::json!({
            "workspace_id": "ws_status_unit",
            "resource_id": "res_workspace_manifest",
            "current_blob_id": "blob_manifest_1",
            "current_key_version": 1,
            "user_id": "usr_owner",
            "device_id": "dev_owner",
            "totp_verified": true,
            "totp_verified_at": "2026-12-13T13:50:00Z",
            "envelopes": [],
            "current_wk_version": 1,
            "wkek_epoch_status": WKEK_EPOCH_STATUS_ACTIVE,
            "capability_claim": base_claim,
            "active_recipient_user_ids": ["usr_owner"],
            "all_active_envelopes_pq_hybrid": true
        });
        let active: KeyEnvelopeAccessResponseDto = serde_json::from_value(active_json).unwrap();
        assert!(!active.is_wkek_stale());
        assert!(active.caller_can_rotate_wkek());
        assert_eq!(
            active.wkek_epoch_status.as_deref(),
            Some(WKEK_EPOCH_STATUS_ACTIVE)
        );
        assert_eq!(active.wkek_stale_reason, None);
        assert_eq!(active.wkek_stale_since, None);

        // 2. Stale manifest with empty active_recipient_user_ids => stale, non-rotatable.
        let stale_json = serde_json::json!({
            "workspace_id": "ws_status_unit",
            "resource_id": "res_workspace_manifest",
            "current_blob_id": "blob_manifest_1",
            "current_key_version": 1,
            "user_id": "usr_viewer",
            "device_id": "dev_viewer",
            "totp_verified": true,
            "totp_verified_at": "2026-12-13T13:50:00Z",
            "envelopes": [],
            "current_wk_version": 1,
            "wkek_epoch_status": WKEK_EPOCH_STATUS_STALE,
            "wkek_stale_reason": WKEK_STALE_REASON_DEVICE_REVOKED,
            "wkek_stale_since": "2026-12-13T13:50:00Z",
            "capability_claim": base_claim,
            "active_recipient_user_ids": [],
            "all_active_envelopes_pq_hybrid": true
        });
        let stale: KeyEnvelopeAccessResponseDto = serde_json::from_value(stale_json).unwrap();
        assert!(stale.is_wkek_stale());
        assert!(!stale.caller_can_rotate_wkek());
        assert_eq!(
            stale.wkek_stale_reason.as_deref(),
            Some(WKEK_STALE_REASON_DEVICE_REVOKED)
        );
        assert_eq!(
            stale.wkek_stale_since.map(|dt| dt.to_rfc3339()),
            Some("2026-12-13T13:50:00+00:00".to_owned())
        );

        // 3. Non-manifest document with active_recipient_user_ids populated => caller_can_rotate_wkek == false.
        let doc_json = serde_json::json!({
            "workspace_id": "ws_status_unit",
            "resource_id": "res_doc_restricted",
            "current_blob_id": "blob_doc_1",
            "current_key_version": 1,
            "user_id": "usr_owner",
            "device_id": "dev_owner",
            "totp_verified": true,
            "totp_verified_at": "2026-12-13T13:50:00Z",
            "envelopes": [],
            "capability_claim": base_claim,
            "active_recipient_user_ids": ["usr_owner"]
        });
        let doc: KeyEnvelopeAccessResponseDto = serde_json::from_value(doc_json).unwrap();
        assert!(!doc.caller_can_rotate_wkek());
        assert!(!doc.is_wkek_stale());

        // 4. Legacy / guest payload omitting wkek_* fields and explicit null payload both deserialize cleanly.
        let legacy_null_json = serde_json::json!({
            "workspace_id": "ws_status_unit",
            "resource_id": "res_doc_guest",
            "current_blob_id": "blob_doc_2",
            "current_key_version": 1,
            "user_id": "usr_guest",
            "device_id": "dev_guest",
            "totp_verified": true,
            "totp_verified_at": "2026-12-13T13:50:00Z",
            "envelopes": [],
            "wkek_epoch_status": null,
            "wkek_stale_reason": null,
            "wkek_stale_since": null,
            "capability_claim": base_claim
        });
        let legacy: KeyEnvelopeAccessResponseDto =
            serde_json::from_value(legacy_null_json).unwrap();
        assert!(!legacy.is_wkek_stale());
        assert_eq!(legacy.wkek_epoch_status, None);
        assert_eq!(legacy.wkek_stale_reason, None);
        assert_eq!(legacy.wkek_stale_since, None);
    }

    #[test]
    fn device_revoke_dto_serde_roundtrip_and_backward_compat() {
        let with_stale = serde_json::json!({
            "device_id": "dev_1",
            "user_id": "usr_alice",
            "status": "revoked",
            "revoked_at": "2026-12-13T13:50:00Z",
            "revoked_envelopes": 2,
            "affected_stale_workspace_ids": ["ws_a", "ws_b"]
        });
        let parsed: DeviceRevokeDto = serde_json::from_value(with_stale).unwrap();
        assert_eq!(parsed.affected_stale_workspace_ids, vec!["ws_a", "ws_b"]);
        let roundtrip: DeviceRevokeDto =
            serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
        assert_eq!(roundtrip, parsed);

        // Empty list MUST always serialize the `affected_stale_workspace_ids` key.
        let empty = DeviceRevokeDto {
            affected_stale_workspace_ids: Vec::new(),
            ..parsed.clone()
        };
        let empty_val = serde_json::to_value(&empty).unwrap();
        assert_eq!(
            empty_val.get("affected_stale_workspace_ids"),
            Some(&serde_json::json!([]))
        );

        // Legacy payload omitting `affected_stale_workspace_ids` deserializes cleanly.
        let legacy = serde_json::json!({
            "device_id": "dev_1",
            "user_id": "usr_alice",
            "status": "revoked",
            "revoked_at": "2026-12-13T13:50:00Z",
            "revoked_envelopes": 0
        });
        let parsed_legacy: DeviceRevokeDto = serde_json::from_value(legacy).unwrap();
        assert_eq!(
            parsed_legacy.affected_stale_workspace_ids,
            Vec::<String>::new()
        );
    }

    #[test]
    fn device_list_dto_serde_backward_compat_and_pagination_fields() {
        let legacy: DeviceListDto = serde_json::from_value(serde_json::json!({
            "devices": []
        }))
        .unwrap();
        assert_eq!(legacy.next_offset, None);
        assert_eq!(legacy.truncated, None);
        let serialized_legacy = serde_json::to_value(&legacy).unwrap();
        assert!(serialized_legacy.get("next_offset").is_none());
        assert!(serialized_legacy.get("truncated").is_none());

        let paginated: DeviceListDto = serde_json::from_value(serde_json::json!({
            "devices": [],
            "next_offset": 100,
            "truncated": true
        }))
        .unwrap();
        assert_eq!(paginated.next_offset, Some(100));
        assert_eq!(paginated.truncated, Some(true));
        let roundtrip: DeviceListDto =
            serde_json::from_str(&serde_json::to_string(&paginated).unwrap()).unwrap();
        assert_eq!(roundtrip, paginated);
    }

    #[tokio::test]
    async fn rotate_keys_checked_and_with_options_serializes_require_pq_correctly() {
        use std::net::Ipv4Addr;
        use std::sync::{Arc, Mutex};

        let captured_bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_bodies);

        let app = axum::Router::new().route(
            "/v1/keys/rotate",
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let captured_clone = Arc::clone(&captured_clone);
                async move {
                    captured_clone.lock().unwrap().push(body);
                    axum::Json(serde_json::json!({
                        "workspace_id": "ws_rot",
                        "resource_id": "res_workspace_manifest",
                        "current_blob_id": "blob_v2",
                        "current_key_version": 2,
                        "revoked_previous_envelopes": 1,
                        "stored_new_envelopes": 1,
                        "updated_at": "2026-12-13T13:50:00Z"
                    }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = VeilApiClient::new(&format!("http://{addr}")).unwrap();
        let access = SecretText::new("access-token");
        let ws_id = WorkspaceId::new("ws_rot").unwrap();
        let res_id = ResourceId::new("res_workspace_manifest").unwrap();
        let dev_id = DeviceId::new("dev_owner").unwrap();

        client
            .rotate_keys_checked(
                &access,
                None,
                &ws_id,
                &res_id,
                "blob_v2",
                2,
                Some(1),
                &dev_id,
                &[],
            )
            .await
            .unwrap();
        client
            .rotate_keys_checked_with_options(
                &access,
                None,
                &ws_id,
                &res_id,
                "blob_v2",
                2,
                Some(1),
                &dev_id,
                &[],
                false,
            )
            .await
            .unwrap();
        client
            .rotate_keys_checked_with_options(
                &access,
                None,
                &ws_id,
                &res_id,
                "blob_v2",
                2,
                Some(1),
                &dev_id,
                &[],
                true,
            )
            .await
            .unwrap();

        server_handle.abort();

        let bodies = captured_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 3);
        assert!(bodies[0].get("require_pq").is_none());
        assert!(bodies[1].get("require_pq").is_none());
        assert_eq!(bodies[2].get("require_pq"), Some(&serde_json::json!(true)));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn get_all_user_device_public_keys_paginates_and_fails_closed_on_anomalies() {
        use std::collections::HashMap;
        use std::net::Ipv4Addr;

        fn sample_pub_key(user_id: &str, device_id: &str) -> serde_json::Value {
            serde_json::json!({
                "device_id": device_id,
                "user_id": user_id,
                "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "algorithm": "x25519",
                "trust_posture": "untrusted",
                "status": "active",
                "enrolled_at": "2026-12-13T13:50:00Z"
            })
        }

        let app = axum::Router::new().route(
            "/v1/users/{user_id}/devices/public-keys",
            axum::routing::get(
                move |axum::extract::Path(user_id): axum::extract::Path<String>,
                      axum::extract::Query(params): axum::extract::Query<
                    HashMap<String, String>,
                >| async move {
                    let offset = params
                        .get("offset")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0);
                    match user_id.as_str() {
                        "usr_multi" => match offset {
                            0 => axum::Json(serde_json::json!({
                                "user_id": "usr_multi",
                                "devices": [
                                    sample_pub_key("usr_multi", "dev_1"),
                                    sample_pub_key("usr_multi", "dev_2")
                                ],
                                "next_offset": 2,
                                "truncated": true
                            })),
                            2 => axum::Json(serde_json::json!({
                                "user_id": "usr_multi",
                                "devices": [
                                    // Intentional overlap with page 0 to test deduplication
                                    sample_pub_key("usr_multi", "dev_2"),
                                    sample_pub_key("usr_multi", "dev_3"),
                                    sample_pub_key("usr_multi", "dev_4")
                                ],
                                "next_offset": 4,
                                "truncated": true
                            })),
                            _ => axum::Json(serde_json::json!({
                                "user_id": "usr_multi",
                                "devices": [sample_pub_key("usr_multi", "dev_5")]
                            })),
                        },
                        "usr_wrong_page_uid" => axum::Json(serde_json::json!({
                            "user_id": "usr_attacker",
                            "devices": []
                        })),
                        "usr_wrong_dev_uid" => axum::Json(serde_json::json!({
                            "user_id": "usr_wrong_dev_uid",
                            "devices": [sample_pub_key("usr_attacker", "dev_bad")]
                        })),
                        "usr_trunc_no_cursor" => axum::Json(serde_json::json!({
                            "user_id": "usr_trunc_no_cursor",
                            "devices": [sample_pub_key("usr_trunc_no_cursor", "dev_1")],
                            "truncated": true
                        })),
                        "usr_non_advancing" => axum::Json(serde_json::json!({
                            "user_id": "usr_non_advancing",
                            "devices": [sample_pub_key("usr_non_advancing", "dev_1")],
                            "next_offset": offset,
                            "truncated": true
                        })),
                        "usr_too_many_pages" => axum::Json(serde_json::json!({
                            "user_id": "usr_too_many_pages",
                            "devices": [sample_pub_key("usr_too_many_pages", &format!("dev_{offset}"))],
                            "next_offset": offset + 1,
                            "truncated": true
                        })),
                        _ => axum::Json(serde_json::json!({
                            "user_id": user_id,
                            "devices": []
                        })),
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = VeilApiClient::new(&format!("http://{addr}")).unwrap();
        let access = SecretText::new("access-token");
        let ws_id = WorkspaceId::new("ws_page").unwrap();
        let caller_dev = DeviceId::new("dev_caller").unwrap();

        // Happy path: 3 pages with overlapping device_id deduplicated cleanly in order.
        let multi_uid = UserId::new("usr_multi").unwrap();
        let all = client
            .get_all_user_device_public_keys_with_bounds(
                &access,
                None,
                &multi_uid,
                &ws_id,
                None,
                &caller_dev,
                Some(2),
                4,
            )
            .await
            .unwrap();
        let ids: Vec<&str> = all.devices.iter().map(|d| d.device_id.as_str()).collect();
        assert_eq!(ids, vec!["dev_1", "dev_2", "dev_3", "dev_4", "dev_5"]);
        assert_eq!(all.next_offset, None);
        assert_eq!(all.truncated, None);

        // Anomaly 1: mismatched page.user_id
        let err = client
            .get_all_user_device_public_keys(
                &access,
                None,
                &UserId::new("usr_wrong_page_uid").unwrap(),
                &ws_id,
                None,
                &caller_dev,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CliError::Transport(ref m) if m.contains("mismatched user_id")));

        // Anomaly 2: mismatched device.user_id
        let err = client
            .get_all_user_device_public_keys(
                &access,
                None,
                &UserId::new("usr_wrong_dev_uid").unwrap(),
                &ws_id,
                None,
                &caller_dev,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CliError::Transport(ref m) if m.contains("owned by")));

        // Anomaly 3: truncated == Some(true) with next_offset == None
        let err = client
            .get_all_user_device_public_keys(
                &access,
                None,
                &UserId::new("usr_trunc_no_cursor").unwrap(),
                &ws_id,
                None,
                &caller_dev,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CliError::Transport(ref m) if m.contains("next_offset")));

        // Anomaly 4: non-advancing next_offset <= current_offset
        let err = client
            .get_all_user_device_public_keys(
                &access,
                None,
                &UserId::new("usr_non_advancing").unwrap(),
                &ws_id,
                None,
                &caller_dev,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CliError::Transport(ref m) if m.contains("non-advancing")));

        // Anomaly 5: exceeds max_pages cap
        let err = client
            .get_all_user_device_public_keys_with_bounds(
                &access,
                None,
                &UserId::new("usr_too_many_pages").unwrap(),
                &ws_id,
                None,
                &caller_dev,
                Some(1),
                3,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, CliError::Transport(ref m) if m.contains("bounded pagination limit"))
        );

        server_handle.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn list_all_devices_paginates_and_fails_closed_on_anomalies() {
        use std::collections::HashMap;
        use std::net::Ipv4Addr;

        fn sample_device(device_id: &str) -> serde_json::Value {
            serde_json::json!({
                "device_id": device_id,
                "user_id": "usr_owner",
                "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "algorithm": "x25519",
                "trust_posture": "untrusted",
                "status": "active",
                "enrolled_at": "2026-12-13T13:50:00Z"
            })
        }

        let app = axum::Router::new().route(
            "/v1/devices",
            axum::routing::get(
                move |headers: axum::http::HeaderMap,
                      axum::extract::Query(params): axum::extract::Query<
                    HashMap<String, String>,
                >| async move {
                    let mode = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let offset = params
                        .get("offset")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0);
                    match mode {
                        "Bearer multi" => match offset {
                            0 => axum::Json(serde_json::json!({
                                "devices": [sample_device("dev_a"), sample_device("dev_b")],
                                "next_offset": 2,
                                "truncated": true
                            })),
                            2 => axum::Json(serde_json::json!({
                                "devices": [sample_device("dev_b"), sample_device("dev_c")]
                            })),
                            _ => axum::Json(serde_json::json!({ "devices": [] })),
                        },
                        "Bearer trunc_no_cursor" => axum::Json(serde_json::json!({
                            "devices": [sample_device("dev_a")],
                            "truncated": true
                        })),
                        "Bearer non_advancing" => axum::Json(serde_json::json!({
                            "devices": [sample_device("dev_a")],
                            "next_offset": offset,
                            "truncated": true
                        })),
                        _ => axum::Json(serde_json::json!({
                            "devices": [sample_device(&format!("dev_{offset}"))],
                            "next_offset": offset + 1,
                            "truncated": true
                        })),
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = VeilApiClient::new(&format!("http://{addr}")).unwrap();

        let all = client
            .list_all_devices_with_bounds(&SecretText::new("multi"), Some(2), 4)
            .await
            .unwrap();
        let ids: Vec<&str> = all.devices.iter().map(|d| d.device_id.as_str()).collect();
        assert_eq!(ids, vec!["dev_a", "dev_b", "dev_c"]);
        assert_eq!(all.next_offset, None);
        assert_eq!(all.truncated, None);

        let err = client
            .list_all_devices(&SecretText::new("trunc_no_cursor"))
            .await
            .unwrap_err();
        assert!(matches!(err, CliError::Transport(ref m) if m.contains("next_offset")));

        let err = client
            .list_all_devices(&SecretText::new("non_advancing"))
            .await
            .unwrap_err();
        assert!(matches!(err, CliError::Transport(ref m) if m.contains("non-advancing")));

        let err = client
            .list_all_devices_with_bounds(&SecretText::new("infinite"), Some(1), 2)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CliError::Transport(ref m) if m.contains("bounded pagination limit"))
        );

        server_handle.abort();
    }
}
