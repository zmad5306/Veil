//! RFC 8032 Ed25519 capability claim signing/verification (Story #19) and
//! ephemeral retrieval session/challenge management (Story #22).
//!
//! # Security Guarantees
//! - Every authorized key envelope retrieval returns a [`SignedCapabilityClaim`]
//!   signed with the server's Ed25519 [`CapabilitySigner`] over domain-separated
//!   canonical JSON bytes so clients can offline-verify access mode, watermark
//!   requirements, key version, and anti-replay nonce without trusting transit.
//! - Ephemeral signing seeds are zeroized immediately after keypair initialization
//!   and private key material never appears in `Debug` output or logs.
//! - Ephemeral retrieval sessions are short-lived, strictly bound to
//!   `(user_id, session_id, device_id, workspace_id, resource_id)`, verified in
//!   constant time, and single-use to prevent replay attacks.

use core::fmt;
use std::collections::HashMap;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeDelta, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::RwLock;
use uuid::Uuid;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use zeroize::Zeroizing;

use crate::audit::{canonical_json_bytes, truncate_to_micros};
use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::policy::{AccessMode, CapabilityConstraints};
use crate::secret::{SecretBytes32, constant_time_str_eq, generate_opaque_token};

/// Domain separation prefix bound into every Ed25519 capability claim signature.
pub const CAPABILITY_CLAIM_SIGNING_DOMAIN: &[u8] = b"veil-v1-capability-claim\n";

/// Canonical signature algorithm identifier for capability claims.
pub const CAPABILITY_SIGNATURE_ALGORITHM: &str = "ed25519";

/// Length in bytes of an Ed25519 public verifying key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Maximum cached ephemeral exchange sessions before pruning stale entries.
pub const MAX_CACHED_EXCHANGE_SESSIONS: usize = 8_192;

/// Default maximum concurrent active (unconsumed, unexpired) ephemeral exchange
/// sessions a single user may hold simultaneously.
pub const DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER: usize = 64;

/// Validated 32-byte RFC 8032 Ed25519 verifying key for offline claim verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapabilityVerifyingKey([u8; ED25519_PUBLIC_KEY_LEN]);

impl CapabilityVerifyingKey {
    /// Wraps a raw 32-byte Ed25519 verifying key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ED25519_PUBLIC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Decodes a standard Base64-encoded 32-byte Ed25519 verifying key.
    pub fn from_b64(encoded: &str) -> Result<Self, ServerError> {
        let decoded =
            BASE64_STANDARD
                .decode(encoded.trim())
                .map_err(|_| ServerError::BadRequest {
                    code: "INVALID_PUBLIC_KEY",
                    message: "Ed25519 public_key_b64 is not valid standard Base64".to_owned(),
                })?;
        let bytes: [u8; ED25519_PUBLIC_KEY_LEN] =
            decoded.try_into().map_err(|_| ServerError::BadRequest {
                code: "INVALID_PUBLIC_KEY",
                message: format!(
                    "Ed25519 verifying key must be exactly {ED25519_PUBLIC_KEY_LEN} bytes"
                ),
            })?;
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte Ed25519 verifying key slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Verifies a raw 64-byte RFC 8032 Ed25519 signature over `message`.
    pub fn verify_bytes(
        &self,
        message: &[u8],
        signature: &[u8; ED25519_SIGNATURE_LEN],
    ) -> Result<(), ServerError> {
        let peer_public_key = UnparsedPublicKey::new(&ED25519, self.0);
        peer_public_key.verify(message, signature).map_err(|_| {
            ServerError::Forbidden("capability claim signature verification failed".to_owned())
        })
    }
}

/// Public Ed25519 verifying key metadata exposed via `GET /v1/keys/capability-public-key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityPublicKeyResponse {
    /// Stable identifier derived from the verifying key's SHA-256 fingerprint.
    pub server_key_id: String,
    /// Signature algorithm (`"ed25519"`).
    pub algorithm: String,
    /// Standard Base64-encoded 32-byte Ed25519 verifying key.
    pub public_key_b64: String,
    /// Lowercase hex SHA-256 fingerprint of the 32-byte verifying key.
    pub fingerprint_sha256: String,
}

/// Canonical capability claims signed by the Orchestration Server upon
/// authorized key envelope retrieval (Story #19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityClaims {
    /// Unique identifier for this issued capability claim (correlated with `AuditStore`).
    pub claim_id: Uuid,
    /// Opaque user identifier authorized for this retrieval.
    pub user_id: String,
    /// Opaque active device identifier authorized to unwrap the returned envelope(s).
    pub device_id: String,
    /// Opaque workspace identifier owning the resource.
    pub workspace_id: String,
    /// Opaque resource identifier whose wrapped key envelope(s) were released.
    pub resource_id: String,
    /// Current monotonic resource key version bound to this capability.
    pub key_version: u32,
    /// Narrowed effective client access mode (`view_only` or `editable`).
    pub access_mode: AccessMode,
    /// Whether the client MUST render a visible/forensic watermark overlay.
    pub watermark_required: bool,
    /// Optional non-secret watermark policy label (e.g. `"CONFIDENTIAL"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Claim issuance timestamp in UTC (microsecond precision).
    pub issued_at: DateTime<Utc>,
    /// Claim expiration timestamp in UTC (monotonically bounded by ABAC `max_session_ttl_secs`).
    pub expires_at: DateTime<Utc>,
    /// Server Ed25519 key identifier matching `GET /v1/keys/capability-public-key`.
    pub server_key_id: String,
    /// Anti-replay retrieval nonce bound to the ephemeral exchange session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval_nonce: Option<String>,
    /// Current opaque encrypted blob identifier in blind storage bound to this retrieval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_blob_id: Option<String>,
    /// Lowercase 64-hex SHA-256 of the committed ciphertext blob (`None` on uncommitted legacy rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_blob_sha256_hex: Option<String>,
    /// Unified strictly monotonic revision counter (`None` whenever `current_blob_sha256_hex` is `None`,
    /// never emitting the uninitialized Migration `0013` default `Some(1)` on legacy rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
}

impl CapabilityClaims {
    /// Computes the deterministic domain-separated bytes signed by Ed25519.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ServerError> {
        let value = serde_json::to_value(self).map_err(|err| {
            ServerError::Internal(format!("failed to serialize capability claims: {err}"))
        })?;
        let canonical_json = canonical_json_bytes(&value);
        let mut msg =
            Vec::with_capacity(CAPABILITY_CLAIM_SIGNING_DOMAIN.len() + canonical_json.len());
        msg.extend_from_slice(CAPABILITY_CLAIM_SIGNING_DOMAIN);
        msg.extend_from_slice(&canonical_json);
        Ok(msg)
    }
}

/// Ed25519-signed capability claim returned alongside authorized wrapped key envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCapabilityClaim {
    /// Canonical policy capability claims verified by the client.
    pub claims: CapabilityClaims,
    /// Signature algorithm identifier (`"ed25519"`).
    pub signature_algorithm: String,
    /// Standard Base64-encoded 64-byte Ed25519 signature over `claims.canonical_signing_bytes()`.
    pub signature_b64: String,
}

impl SignedCapabilityClaim {
    /// Offline-verifies the Ed25519 signature against `verifying_key`.
    pub fn verify(&self, verifying_key: &CapabilityVerifyingKey) -> Result<(), ServerError> {
        if self.signature_algorithm != CAPABILITY_SIGNATURE_ALGORITHM {
            return Err(ServerError::BadRequest {
                code: "INVALID_CAPABILITY_SIGNATURE",
                message: format!(
                    "unsupported capability signature algorithm `{}`",
                    self.signature_algorithm
                ),
            });
        }
        let sig_bytes =
            BASE64_STANDARD
                .decode(&self.signature_b64)
                .map_err(|_| ServerError::BadRequest {
                    code: "INVALID_CAPABILITY_SIGNATURE",
                    message: "capability signature_b64 is not valid Base64".to_owned(),
                })?;
        let sig_arr: [u8; ED25519_SIGNATURE_LEN] =
            sig_bytes.try_into().map_err(|_| ServerError::BadRequest {
                code: "INVALID_CAPABILITY_SIGNATURE",
                message: format!(
                    "Ed25519 capability signature must be {ED25519_SIGNATURE_LEN} bytes"
                ),
            })?;
        let msg = self.claims.canonical_signing_bytes()?;
        verifying_key.verify_bytes(&msg, &sig_arr)
    }

    /// Offline-verifies the signature using a Base64-encoded 32-byte Ed25519 verifying key.
    pub fn verify_with_public_key_b64(&self, public_key_b64: &str) -> Result<(), ServerError> {
        let verifying_key = CapabilityVerifyingKey::from_b64(public_key_b64)?;
        self.verify(&verifying_key)
    }

    /// Offline-verifies both the Ed25519 signature and claim validity window at `now`.
    pub fn verify_at(
        &self,
        verifying_key: &CapabilityVerifyingKey,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        self.verify(verifying_key)?;
        if now < self.claims.issued_at || now > self.claims.expires_at {
            return Err(ServerError::Forbidden(
                "capability claim is outside its validity window".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Parameters for issuing a signed capability claim.
#[derive(Debug, Clone)]
pub struct CapabilityClaimInput {
    /// Pre-generated claim ID correlated with the audit log entry.
    pub claim_id: Uuid,
    /// Authorized user identifier.
    pub user_id: UserId,
    /// Authorized active device identifier.
    pub device_id: DeviceId,
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Target resource identifier.
    pub resource_id: ResourceId,
    /// Current monotonic resource key version.
    pub key_version: u32,
    /// Optional anti-replay retrieval nonce bound into the signed claim.
    pub retrieval_nonce: Option<String>,
    /// Current opaque encrypted blob identifier bound into the signed claim.
    pub current_blob_id: Option<String>,
    /// Lowercase 64-hex SHA-256 of the committed ciphertext blob (`None` iff uncommitted legacy row).
    pub current_blob_sha256_hex: Option<String>,
    /// Unified monotonic revision counter (`None` iff `current_blob_sha256_hex` is `None`).
    pub current_revision: Option<u64>,
}

/// RFC 8032 Ed25519 capability-signing service held in [`crate::AppState`].
///
/// The private keypair is redacted from `Debug` and never exported.
pub struct CapabilitySigner {
    key_pair: Ed25519KeyPair,
    verifying_key: CapabilityVerifyingKey,
    server_key_id: String,
    verifying_key_b64: String,
    fingerprint_sha256: String,
}

impl fmt::Debug for CapabilitySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilitySigner")
            .field("key_pair", &"[REDACTED]")
            .field("verifying_key", &self.verifying_key)
            .field("server_key_id", &self.server_key_id)
            .field("verifying_key_b64", &self.verifying_key_b64)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .finish()
    }
}

impl CapabilitySigner {
    /// Constructs a [`CapabilitySigner`] from a configured 32-byte RFC 8032 Ed25519 seed.
    pub fn from_seed(seed: &SecretBytes32) -> Result<Self, ServerError> {
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed.expose_bytes()).map_err(|_| {
            ServerError::Internal("failed to initialize Ed25519 capability signing key".to_owned())
        })?;
        Self::from_key_pair(key_pair)
    }

    /// Generates a fresh ephemeral Ed25519 keypair from `OsRng`.
    pub fn generate_ephemeral() -> Result<Self, ServerError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed.as_slice()).map_err(|_| {
            ServerError::Internal("failed to generate ephemeral Ed25519 signing key".to_owned())
        })?;
        Self::from_key_pair(key_pair)
    }

    /// Constructs a [`CapabilitySigner`] from [`ServerConfig`], using the
    /// configured seed when present or generating a fresh ephemeral keypair.
    pub fn from_config(config: &ServerConfig) -> Result<Self, ServerError> {
        config
            .capability_signing_key
            .as_ref()
            .map_or_else(Self::generate_ephemeral, Self::from_seed)
    }

    fn from_key_pair(key_pair: Ed25519KeyPair) -> Result<Self, ServerError> {
        let vk_bytes: [u8; ED25519_PUBLIC_KEY_LEN] =
            key_pair.public_key().as_ref().try_into().map_err(|_| {
                ServerError::Internal("unexpected Ed25519 public key length".to_owned())
            })?;
        let verifying_key = CapabilityVerifyingKey::from_bytes(vk_bytes);
        let fingerprint_sha256 = hex::encode(Sha256::digest(vk_bytes));
        let server_key_id = format!("cap_ed25519_{}", &fingerprint_sha256[..16]);
        let verifying_key_b64 = BASE64_STANDARD.encode(vk_bytes);
        Ok(Self {
            key_pair,
            verifying_key,
            server_key_id,
            verifying_key_b64,
            fingerprint_sha256,
        })
    }

    /// Returns the deterministic server key identifier embedded in signed claims.
    #[must_use]
    pub fn server_key_id(&self) -> &str {
        &self.server_key_id
    }

    /// Returns the Ed25519 verifying key for offline verification.
    #[must_use]
    pub const fn verifying_key(&self) -> &CapabilityVerifyingKey {
        &self.verifying_key
    }

    /// Returns the public key metadata response for `GET /v1/keys/capability-public-key`.
    #[must_use]
    pub fn public_key_info(&self) -> CapabilityPublicKeyResponse {
        CapabilityPublicKeyResponse {
            server_key_id: self.server_key_id.clone(),
            algorithm: CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
            public_key_b64: self.verifying_key_b64.clone(),
            fingerprint_sha256: self.fingerprint_sha256.clone(),
        }
    }

    /// Builds and signs a [`SignedCapabilityClaim`] applying monotonic TTL
    /// narrowing from `capabilities.max_session_ttl_secs`.
    pub fn issue_signed_claim(
        &self,
        input: CapabilityClaimInput,
        capabilities: &CapabilityConstraints,
        now: DateTime<Utc>,
        default_ttl_secs: i64,
    ) -> Result<SignedCapabilityClaim, ServerError> {
        let base_ttl = u64::try_from(default_ttl_secs.max(1)).unwrap_or(300);
        let effective_ttl = capabilities
            .max_session_ttl_secs
            .map_or(base_ttl, |cap| cap.min(base_ttl))
            .max(1);
        let ttl_i64 = i64::try_from(effective_ttl).unwrap_or(default_ttl_secs.max(1));

        // Fail-closed defense-in-depth for ADR-005 §3.5.1 Pre-ADR-005 Legacy Row Emission Invariant:
        // `current_blob_sha256_hex` and `current_revision` MUST be both `Some` (committed) or both `None`
        // (uncommitted legacy row), never leaking the Migration `0013` default `Some(1)` when uncommitted.
        match (&input.current_blob_sha256_hex, input.current_revision) {
            (None, Some(_)) | (Some(_), None) => {
                return Err(ServerError::Internal(
                    "capability claim freshness fields inconsistent: current_blob_sha256_hex and current_revision must both be Some or both None".to_owned(),
                ));
            }
            (Some(_), Some(0)) => {
                return Err(ServerError::Internal(
                    "capability claim current_revision must be >= 1 when present".to_owned(),
                ));
            }
            _ => {}
        }

        let issued_at = truncate_to_micros(now);
        let expires_at = truncate_to_micros(issued_at + TimeDelta::seconds(ttl_i64));

        let claims = CapabilityClaims {
            claim_id: input.claim_id,
            user_id: input.user_id.as_str().to_owned(),
            device_id: input.device_id.as_str().to_owned(),
            workspace_id: input.workspace_id.as_str().to_owned(),
            resource_id: input.resource_id.as_str().to_owned(),
            key_version: input.key_version,
            access_mode: capabilities.access_mode,
            watermark_required: capabilities.watermark_required,
            watermark_label: capabilities.watermark_label.clone(),
            issued_at,
            expires_at,
            server_key_id: self.server_key_id.clone(),
            retrieval_nonce: input.retrieval_nonce,
            current_blob_id: input.current_blob_id,
            current_blob_sha256_hex: input.current_blob_sha256_hex,
            current_revision: input.current_revision,
        };

        self.sign_claims(claims)
    }

    /// Signs a pre-constructed [`CapabilityClaims`] payload with RFC 8032 Ed25519.
    pub fn sign_claims(
        &self,
        claims: CapabilityClaims,
    ) -> Result<SignedCapabilityClaim, ServerError> {
        let msg = claims.canonical_signing_bytes()?;
        let signature = self.key_pair.sign(&msg);
        Ok(SignedCapabilityClaim {
            claims,
            signature_algorithm: CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
            signature_b64: BASE64_STANDARD.encode(signature.as_ref()),
        })
    }
}

/// Short-lived, single-use ephemeral key-retrieval session bound to
/// `(user_id, session_id, device_id, workspace_id, resource_id)`.
#[derive(Clone, PartialEq, Eq)]
pub struct EphemeralExchangeSession {
    /// Unique identifier for this ephemeral retrieval session.
    pub exchange_session_id: Uuid,
    /// Server-generated 256-bit anti-replay nonce bound into the signed capability claim.
    pub retrieval_nonce: String,
    /// Owning user identifier.
    pub user_id: UserId,
    /// Owning authenticated session identifier.
    pub session_id: Uuid,
    /// Authorized active device identifier.
    pub device_id: DeviceId,
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Target resource identifier.
    pub resource_id: ResourceId,
    /// Session issuance timestamp in UTC.
    pub issued_at: DateTime<Utc>,
    /// Short-lived expiration timestamp in UTC.
    pub expires_at: DateTime<Utc>,
    /// Consumption timestamp (`None` until redeemed once).
    pub consumed_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for EphemeralExchangeSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralExchangeSession")
            .field("exchange_session_id", &self.exchange_session_id)
            .field("retrieval_nonce", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("device_id", &self.device_id)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .finish()
    }
}

/// Parameters verifying an ephemeral retrieval session binding during consumption.
#[derive(Clone)]
pub struct ExchangeSessionBinding<'a> {
    /// Ephemeral exchange session ID issued by `POST /v1/keys/exchange/session`.
    pub exchange_session_id: Uuid,
    /// Client-echoed `retrieval_nonce` verified as non-empty in constant time.
    pub expected_nonce: &'a str,
    /// Authenticated caller user identifier.
    pub user_id: &'a UserId,
    /// Authenticated caller session identifier.
    pub session_id: Uuid,
    /// Target active device identifier.
    pub device_id: &'a DeviceId,
    /// Target workspace identifier.
    pub workspace_id: &'a WorkspaceId,
    /// Target resource identifier.
    pub resource_id: &'a ResourceId,
    /// Current evaluation timestamp from `Clock`.
    pub now: DateTime<Utc>,
}

impl fmt::Debug for ExchangeSessionBinding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangeSessionBinding")
            .field("exchange_session_id", &self.exchange_session_id)
            .field("expected_nonce", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("device_id", &self.device_id)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("now", &self.now)
            .finish()
    }
}

/// Persistence abstraction for short-lived single-use ephemeral key-exchange sessions.
///
/// Implemented by [`ExchangeSessionManager`] (bounded in-memory backend for tests /
/// single-node dev) and [`crate::store::PostgresExchangeSessionStore`] (atomic
/// multi-replica PostgreSQL backend).
#[async_trait]
pub trait ExchangeSessionStore: Send + Sync + fmt::Debug {
    /// Creates and stores a fresh ephemeral retrieval session bound to
    /// `(user_id, session_id, device_id, workspace_id, resource_id)`.
    #[allow(clippy::too_many_arguments)]
    async fn create_session(
        &self,
        user_id: UserId,
        session_id: Uuid,
        device_id: DeviceId,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Result<EphemeralExchangeSession, ServerError>;

    /// Atomically verifies scope binding, constant-time nonce match, expiration,
    /// and single-use replay status, marking the session consumed and returning
    /// the verified `retrieval_nonce`.
    async fn consume_session(
        &self,
        binding: &ExchangeSessionBinding<'_>,
    ) -> Result<Result<String, &'static str>, ServerError>;
}

/// Concurrency-safe, strictly capacity-bounded in-memory manager for short-lived
/// single-use retrieval sessions.
#[derive(Debug)]
pub struct ExchangeSessionManager {
    sessions: RwLock<HashMap<Uuid, EphemeralExchangeSession>>,
    max_sessions: usize,
    max_sessions_per_user: usize,
}

impl Default for ExchangeSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ExchangeSessionManager {
    /// Creates an empty [`ExchangeSessionManager`] with the default hard capacity
    /// (`MAX_CACHED_EXCHANGE_SESSIONS`) and per-user cap
    /// (`DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            MAX_CACHED_EXCHANGE_SESSIONS,
            DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER,
        )
    }

    /// Creates an empty [`ExchangeSessionManager`] enforcing an explicit hard
    /// maximum number of tracked sessions (clamped to at least 1).
    #[must_use]
    pub fn with_max_sessions(max_sessions: usize) -> Self {
        Self::with_limits(max_sessions, DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER)
    }

    /// Creates an empty [`ExchangeSessionManager`] enforcing explicit global and
    /// per-user active session ceilings (each clamped to at least 1, and per-user
    /// clamped to `<= max_sessions`).
    #[must_use]
    pub fn with_limits(max_sessions: usize, max_sessions_per_user: usize) -> Self {
        let clamped_global = max_sessions.max(1);
        let clamped_per_user = max_sessions_per_user.max(1).min(clamped_global);
        Self {
            sessions: RwLock::new(HashMap::new()),
            max_sessions: clamped_global,
            max_sessions_per_user: clamped_per_user,
        }
    }

    /// Creates and stores a fresh ephemeral retrieval session bound to
    /// `(user_id, session_id, device_id, workspace_id, resource_id)`.
    ///
    /// Enforces both a per-user active/retained cap and a global hard capacity
    /// limit so no single tenant can exhaust all global slots or evict other
    /// tenants' consumed replay-detection nonces.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_session(
        &self,
        user_id: UserId,
        session_id: Uuid,
        device_id: DeviceId,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Result<EphemeralExchangeSession, ServerError> {
        let issued_at = truncate_to_micros(now);
        let expires_at = truncate_to_micros(issued_at + TimeDelta::seconds(ttl_secs.max(1)));
        let nonce = generate_opaque_token().expose_secret().to_owned();
        let session = EphemeralExchangeSession {
            exchange_session_id: Uuid::new_v4(),
            retrieval_nonce: nonce,
            user_id,
            session_id,
            device_id,
            workspace_id,
            resource_id,
            issued_at,
            expires_at,
            consumed_at: None,
        };

        let mut guard = self.sessions.write().await;

        // Step 1: Enforce per-user active (unconsumed, unexpired) session cap BEFORE
        // touching global capacity or reclaiming any other tenant's consumed nonces.
        let user_active_count = guard
            .values()
            .filter(|existing| {
                existing.user_id == session.user_id
                    && existing.consumed_at.is_none()
                    && existing.expires_at > issued_at
            })
            .count();
        if user_active_count >= self.max_sessions_per_user {
            return Err(ServerError::TooManyRequests {
                code: "EXCHANGE_SESSION_CAPACITY_EXCEEDED",
                message: "too many active key-exchange sessions for this user; retry shortly"
                    .to_owned(),
                retry_after_secs: 5,
            });
        }

        // Step 2: Bound per-user consumed rows (evicting only THIS user's oldest
        // consumed nonces when they exceed their per-user consumed quota) so a single
        // user looping create+consume cannot fill global capacity and flush other
        // tenants' consumed replay-detection nonces.
        let mut user_consumed: Vec<(Uuid, DateTime<Utc>)> = guard
            .iter()
            .filter(|(_, existing)| {
                existing.user_id == session.user_id
                    && existing.consumed_at.is_some()
                    && existing.expires_at > issued_at
            })
            .map(|(id, existing)| (*id, existing.consumed_at.unwrap_or(existing.issued_at)))
            .collect();
        if user_consumed.len() > self.max_sessions_per_user {
            user_consumed.sort_by_key(|(_, ts)| *ts);
            let excess = user_consumed.len() - self.max_sessions_per_user;
            for (id, _) in user_consumed.into_iter().take(excess) {
                guard.remove(&id);
            }
        }

        // Step 3: Enforce global hard capacity limit.
        if guard.len() >= self.max_sessions {
            // Evict all expired sessions first.
            guard.retain(|_, existing| existing.expires_at > issued_at);
        }
        if guard.len() >= self.max_sessions {
            // Reclaim this user's own consumed sessions before touching any other tenant.
            guard.retain(|_, existing| {
                !(existing.user_id == session.user_id && existing.consumed_at.is_some())
            });
        }
        if guard.len() >= self.max_sessions {
            // Reclaim only the oldest consumed sessions needed to open a single slot,
            // preserving recent replay-detection nonces for other tenants.
            let mut consumed: Vec<(Uuid, DateTime<Utc>)> = guard
                .iter()
                .filter(|(_, existing)| existing.consumed_at.is_some())
                .map(|(id, existing)| (*id, existing.consumed_at.unwrap_or(existing.issued_at)))
                .collect();
            consumed.sort_by_key(|(_, ts)| *ts);
            let needed = guard.len() - self.max_sessions + 1;
            for (id, _) in consumed.into_iter().take(needed) {
                guard.remove(&id);
            }
        }
        if guard.len() >= self.max_sessions {
            // Hard global capacity limit reached with active unconsumed sessions.
            return Err(ServerError::TooManyRequests {
                code: "EXCHANGE_SESSION_CAPACITY_EXCEEDED",
                message: "too many active key-exchange sessions; retry shortly".to_owned(),
                retry_after_secs: 5,
            });
        }
        guard.insert(session.exchange_session_id, session.clone());
        Ok(session)
    }

    /// Atomically verifies scope binding, required non-empty nonce, expiration,
    /// and single-use replay status, marking the session consumed and returning
    /// its bound `retrieval_nonce`.
    pub async fn consume_session(
        &self,
        binding: &ExchangeSessionBinding<'_>,
    ) -> Result<String, &'static str> {
        if binding.expected_nonce.trim().is_empty() {
            return Err("EXCHANGE_SESSION_NONCE_MISMATCH");
        }

        let mut guard = self.sessions.write().await;
        let Some(record) = guard.get_mut(&binding.exchange_session_id) else {
            return Err("EXCHANGE_SESSION_INVALID");
        };

        if record.user_id != *binding.user_id
            || record.session_id != binding.session_id
            || record.device_id != *binding.device_id
            || record.workspace_id != *binding.workspace_id
            || record.resource_id != *binding.resource_id
        {
            return Err("EXCHANGE_SESSION_MISMATCH");
        }

        if !constant_time_str_eq(binding.expected_nonce, &record.retrieval_nonce) {
            return Err("EXCHANGE_SESSION_NONCE_MISMATCH");
        }

        if record.consumed_at.is_some() {
            return Err("EXCHANGE_SESSION_REPLAYED");
        }

        if binding.now > record.expires_at {
            return Err("EXCHANGE_SESSION_EXPIRED");
        }

        record.consumed_at = Some(truncate_to_micros(binding.now));
        Ok(record.retrieval_nonce.clone())
    }
}

#[async_trait]
impl ExchangeSessionStore for ExchangeSessionManager {
    async fn create_session(
        &self,
        user_id: UserId,
        session_id: Uuid,
        device_id: DeviceId,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Result<EphemeralExchangeSession, ServerError> {
        Self::create_session(
            self,
            user_id,
            session_id,
            device_id,
            workspace_id,
            resource_id,
            now,
            ttl_secs,
        )
        .await
    }

    async fn consume_session(
        &self,
        binding: &ExchangeSessionBinding<'_>,
    ) -> Result<Result<String, &'static str>, ServerError> {
        Ok(Self::consume_session(self, binding).await)
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;

    use super::*;

    #[test]
    fn rfc8032_ed25519_test_vector_1_matches_wire_standard() {
        // RFC 8032 Section 7.1 TEST 1 (32-byte seed -> 32-byte public key, 64-byte signature over b"").
        let seed_bytes: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let expected_pk =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let expected_sig: [u8; 64] = hex::decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap()
        .try_into()
        .unwrap();

        let signer = CapabilitySigner::from_seed(&SecretBytes32::new(seed_bytes)).unwrap();
        assert_eq!(signer.verifying_key().as_bytes(), expected_pk.as_slice());

        let sig = signer.key_pair.sign(b"");
        assert_eq!(sig.as_ref(), expected_sig.as_slice());
        assert!(
            signer
                .verifying_key()
                .verify_bytes(b"", &expected_sig)
                .is_ok()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn signed_capability_claim_verifies_and_detects_tampering() {
        let seed = SecretBytes32::new([0x42; 32]);
        let signer = CapabilitySigner::from_seed(&seed).unwrap();
        let pub_info = signer.public_key_info();
        assert_eq!(pub_info.algorithm, "ed25519");
        assert!(format!("{signer:?}").contains("REDACTED"));
        assert!(!format!("{signer:?}").contains("42424242"));

        let now = Utc.with_ymd_and_hms(2026, 6, 3, 14, 0, 0).unwrap();
        let caps = CapabilityConstraints {
            access_mode: AccessMode::ViewOnly,
            watermark_required: true,
            watermark_label: Some("CONFIDENTIAL".to_owned()),
            max_session_ttl_secs: Some(120),
        };
        let claim = signer
            .issue_signed_claim(
                CapabilityClaimInput {
                    claim_id: Uuid::new_v4(),
                    user_id: UserId::new("usr_alice").unwrap(),
                    device_id: DeviceId::new("dev_laptop_01").unwrap(),
                    workspace_id: WorkspaceId::new("ws_board").unwrap(),
                    resource_id: ResourceId::new("res_01").unwrap(),
                    key_version: 3,
                    retrieval_nonce: Some("nonce_abc_123".to_owned()),
                    current_blob_id: Some("blob_0123456789abcdef0123456789abcdef".to_owned()),
                    current_blob_sha256_hex: Some("ab".repeat(32)),
                    current_revision: Some(4),
                },
                &caps,
                now,
                300,
            )
            .unwrap();

        assert_eq!(claim.claims.expires_at, now + TimeDelta::seconds(120));
        assert_eq!(claim.claims.server_key_id, pub_info.server_key_id);
        assert_eq!(
            claim.claims.current_blob_id.as_deref(),
            Some("blob_0123456789abcdef0123456789abcdef")
        );
        assert_eq!(claim.claims.current_revision, Some(4));
        assert!(claim.verify(signer.verifying_key()).is_ok());
        assert!(
            claim
                .verify_with_public_key_b64(&pub_info.public_key_b64)
                .is_ok()
        );
        assert!(claim.verify_at(signer.verifying_key(), now).is_ok());
        assert!(
            claim
                .verify_at(signer.verifying_key(), now + TimeDelta::seconds(121))
                .is_err()
        );

        // Tampering any claim field (including blob freshness fields) MUST fail verification.
        let mut tampered = claim.clone();
        tampered.claims.access_mode = AccessMode::Editable;
        assert!(tampered.verify(signer.verifying_key()).is_err());

        let mut tampered_blob = claim.clone();
        tampered_blob.claims.current_blob_id =
            Some("blob_ffffffffffffffffffffffffffffffff".to_owned());
        assert!(tampered_blob.verify(signer.verifying_key()).is_err());

        let mut tampered_sha = claim.clone();
        tampered_sha.claims.current_blob_sha256_hex = Some("cd".repeat(32));
        assert!(tampered_sha.verify(signer.verifying_key()).is_err());

        let mut tampered_rev = claim;
        tampered_rev.claims.current_revision = Some(3);
        assert!(tampered_rev.verify(signer.verifying_key()).is_err());

        // Legacy uncommitted claim: current_blob_id = Some, both sha256 & revision = None (omitted in JSON).
        let legacy_claim = signer
            .issue_signed_claim(
                CapabilityClaimInput {
                    claim_id: Uuid::new_v4(),
                    user_id: UserId::new("usr_alice").unwrap(),
                    device_id: DeviceId::new("dev_laptop_01").unwrap(),
                    workspace_id: WorkspaceId::new("ws_board").unwrap(),
                    resource_id: ResourceId::new("res_01").unwrap(),
                    key_version: 1,
                    retrieval_nonce: Some("nonce_legacy".to_owned()),
                    current_blob_id: Some("blob_legacy".to_owned()),
                    current_blob_sha256_hex: None,
                    current_revision: None,
                },
                &caps,
                now,
                300,
            )
            .unwrap();
        let legacy_json = serde_json::to_value(&legacy_claim.claims).unwrap();
        assert_eq!(legacy_json["current_blob_id"], "blob_legacy");
        assert!(legacy_json.get("current_blob_sha256_hex").is_none());
        assert!(legacy_json.get("current_revision").is_none());
        assert!(legacy_claim.verify(signer.verifying_key()).is_ok());

        // Mismatched (None, Some(1)) MUST fail closed (preventing default-1 leakage!).
        let mismatch_err = signer
            .issue_signed_claim(
                CapabilityClaimInput {
                    claim_id: Uuid::new_v4(),
                    user_id: UserId::new("usr_alice").unwrap(),
                    device_id: DeviceId::new("dev_laptop_01").unwrap(),
                    workspace_id: WorkspaceId::new("ws_board").unwrap(),
                    resource_id: ResourceId::new("res_01").unwrap(),
                    key_version: 1,
                    retrieval_nonce: Some("nonce_bad".to_owned()),
                    current_blob_id: Some("blob_legacy".to_owned()),
                    current_blob_sha256_hex: None,
                    current_revision: Some(1),
                },
                &caps,
                now,
                300,
            )
            .unwrap_err();
        assert!(matches!(mismatch_err, ServerError::Internal(_)));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn exchange_session_enforces_binding_required_nonce_single_use_and_expiry() {
        let mgr = ExchangeSessionManager::new();
        let now = Utc.with_ymd_and_hms(2026, 6, 3, 14, 0, 0).unwrap();
        let uid = UserId::new("usr_alice").unwrap();
        let sid = Uuid::new_v4();
        let dev = DeviceId::new("dev_01").unwrap();
        let ws = WorkspaceId::new("ws_01").unwrap();
        let res = ResourceId::new("res_01").unwrap();

        let created = mgr
            .create_session(
                uid.clone(),
                sid,
                dev.clone(),
                ws.clone(),
                res.clone(),
                now,
                60,
            )
            .await
            .unwrap();

        // Empty or mismatched nonce fails without consuming.
        assert_eq!(
            mgr.consume_session(&ExchangeSessionBinding {
                exchange_session_id: created.exchange_session_id,
                expected_nonce: "",
                user_id: &uid,
                session_id: sid,
                device_id: &dev,
                workspace_id: &ws,
                resource_id: &res,
                now,
            })
            .await,
            Err("EXCHANGE_SESSION_NONCE_MISMATCH")
        );
        assert_eq!(
            mgr.consume_session(&ExchangeSessionBinding {
                exchange_session_id: created.exchange_session_id,
                expected_nonce: "wrong_nonce",
                user_id: &uid,
                session_id: sid,
                device_id: &dev,
                workspace_id: &ws,
                resource_id: &res,
                now,
            })
            .await,
            Err("EXCHANGE_SESSION_NONCE_MISMATCH")
        );

        // Wrong device fails mismatch without consuming.
        let other_dev = DeviceId::new("dev_02").unwrap();
        assert_eq!(
            mgr.consume_session(&ExchangeSessionBinding {
                exchange_session_id: created.exchange_session_id,
                expected_nonce: &created.retrieval_nonce,
                user_id: &uid,
                session_id: sid,
                device_id: &other_dev,
                workspace_id: &ws,
                resource_id: &res,
                now,
            })
            .await,
            Err("EXCHANGE_SESSION_MISMATCH")
        );

        // Valid consume succeeds once.
        let nonce = mgr
            .consume_session(&ExchangeSessionBinding {
                exchange_session_id: created.exchange_session_id,
                expected_nonce: &created.retrieval_nonce,
                user_id: &uid,
                session_id: sid,
                device_id: &dev,
                workspace_id: &ws,
                resource_id: &res,
                now,
            })
            .await
            .unwrap();
        assert_eq!(nonce, created.retrieval_nonce);

        // Second consume is rejected as replay.
        assert_eq!(
            mgr.consume_session(&ExchangeSessionBinding {
                exchange_session_id: created.exchange_session_id,
                expected_nonce: &created.retrieval_nonce,
                user_id: &uid,
                session_id: sid,
                device_id: &dev,
                workspace_id: &ws,
                resource_id: &res,
                now,
            })
            .await,
            Err("EXCHANGE_SESSION_REPLAYED")
        );

        // Expired session is rejected.
        let expiring = mgr
            .create_session(
                uid.clone(),
                sid,
                dev.clone(),
                ws.clone(),
                res.clone(),
                now,
                30,
            )
            .await
            .unwrap();
        assert_eq!(
            mgr.consume_session(&ExchangeSessionBinding {
                exchange_session_id: expiring.exchange_session_id,
                expected_nonce: &expiring.retrieval_nonce,
                user_id: &uid,
                session_id: sid,
                device_id: &dev,
                workspace_id: &ws,
                resource_id: &res,
                now: now + TimeDelta::seconds(31),
            })
            .await,
            Err("EXCHANGE_SESSION_EXPIRED")
        );
    }

    #[tokio::test]
    async fn exchange_session_manager_enforces_hard_capacity_bound_and_evicts_expired_first() {
        let mgr = ExchangeSessionManager::with_max_sessions(2);
        let now = Utc.with_ymd_and_hms(2026, 6, 3, 14, 0, 0).unwrap();
        let uid = UserId::new("usr_alice").unwrap();
        let sid = Uuid::new_v4();
        let dev = DeviceId::new("dev_01").unwrap();
        let ws = WorkspaceId::new("ws_01").unwrap();
        let res = ResourceId::new("res_01").unwrap();

        let s1 = mgr
            .create_session(
                uid.clone(),
                sid,
                dev.clone(),
                ws.clone(),
                res.clone(),
                now,
                30,
            )
            .await
            .unwrap();
        let _s2 = mgr
            .create_session(
                uid.clone(),
                sid,
                dev.clone(),
                ws.clone(),
                res.clone(),
                now,
                60,
            )
            .await
            .unwrap();

        // Active burst exceeding capacity returns 429 TooManyRequests instead of unbounded growth.
        let burst_err = mgr
            .create_session(
                uid.clone(),
                sid,
                dev.clone(),
                ws.clone(),
                res.clone(),
                now,
                60,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            burst_err,
            ServerError::TooManyRequests {
                code: "EXCHANGE_SESSION_CAPACITY_EXCEEDED",
                ..
            }
        ));

        // Consuming s1 allows eviction of consumed entries and admits a new session.
        mgr.consume_session(&ExchangeSessionBinding {
            exchange_session_id: s1.exchange_session_id,
            expected_nonce: &s1.retrieval_nonce,
            user_id: &uid,
            session_id: sid,
            device_id: &dev,
            workspace_id: &ws,
            resource_id: &res,
            now,
        })
        .await
        .unwrap();
        let _s3 = mgr
            .create_session(
                uid.clone(),
                sid,
                dev.clone(),
                ws.clone(),
                res.clone(),
                now,
                30,
            )
            .await
            .unwrap();

        // Once active sessions expire, expired entries are evicted automatically.
        let _s4 = mgr
            .create_session(uid, sid, dev, ws, res, now + TimeDelta::seconds(61), 60)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn exchange_session_manager_enforces_per_user_cap_and_protects_other_tenants_nonces() {
        let mgr = ExchangeSessionManager::with_limits(8, 2);
        let now = Utc.with_ymd_and_hms(2026, 6, 3, 14, 0, 0).unwrap();
        let alice = UserId::new("usr_alice_tenant").unwrap();
        let bob = UserId::new("usr_bob_tenant").unwrap();
        let sid_a = Uuid::new_v4();
        let sid_b = Uuid::new_v4();
        let dev_a = DeviceId::new("dev_alice").unwrap();
        let dev_b = DeviceId::new("dev_bob").unwrap();
        let ws = WorkspaceId::new("ws_shared").unwrap();
        let res = ResourceId::new("res_shared").unwrap();

        // Bob creates and consumes a session; his consumed nonce must stay protected for replay checks.
        let bob_s1 = mgr
            .create_session(
                bob.clone(),
                sid_b,
                dev_b.clone(),
                ws.clone(),
                res.clone(),
                now,
                60,
            )
            .await
            .unwrap();
        mgr.consume_session(&ExchangeSessionBinding {
            exchange_session_id: bob_s1.exchange_session_id,
            expected_nonce: &bob_s1.retrieval_nonce,
            user_id: &bob,
            session_id: sid_b,
            device_id: &dev_b,
            workspace_id: &ws,
            resource_id: &res,
            now,
        })
        .await
        .unwrap();

        // Alice creates & consumes 20 sessions in a loop to try to flush Bob's consumed nonce.
        for step in 0..20i64 {
            let ts = now + TimeDelta::milliseconds(step);
            let s = mgr
                .create_session(
                    alice.clone(),
                    sid_a,
                    dev_a.clone(),
                    ws.clone(),
                    res.clone(),
                    ts,
                    60,
                )
                .await
                .unwrap();
            mgr.consume_session(&ExchangeSessionBinding {
                exchange_session_id: s.exchange_session_id,
                expected_nonce: &s.retrieval_nonce,
                user_id: &alice,
                session_id: sid_a,
                device_id: &dev_a,
                workspace_id: &ws,
                resource_id: &res,
                now: ts,
            })
            .await
            .unwrap();
        }

        // Bob's consumed session MUST still return EXCHANGE_SESSION_REPLAYED (not evicted to INVALID).
        assert_eq!(
            mgr.consume_session(&ExchangeSessionBinding {
                exchange_session_id: bob_s1.exchange_session_id,
                expected_nonce: &bob_s1.retrieval_nonce,
                user_id: &bob,
                session_id: sid_b,
                device_id: &dev_b,
                workspace_id: &ws,
                resource_id: &res,
                now: now + TimeDelta::seconds(1),
            })
            .await,
            Err("EXCHANGE_SESSION_REPLAYED")
        );

        // Alice hits her per-user active cap (2) while global cap (8) still has ample headroom for Bob.
        let _a1 = mgr
            .create_session(
                alice.clone(),
                sid_a,
                dev_a.clone(),
                ws.clone(),
                res.clone(),
                now + TimeDelta::seconds(2),
                60,
            )
            .await
            .unwrap();
        let _a2 = mgr
            .create_session(
                alice.clone(),
                sid_a,
                dev_a.clone(),
                ws.clone(),
                res.clone(),
                now + TimeDelta::seconds(2),
                60,
            )
            .await
            .unwrap();
        let alice_third = mgr
            .create_session(
                alice.clone(),
                sid_a,
                dev_a.clone(),
                ws.clone(),
                res.clone(),
                now + TimeDelta::seconds(2),
                60,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            alice_third,
            ServerError::TooManyRequests {
                code: "EXCHANGE_SESSION_CAPACITY_EXCEEDED",
                ..
            }
        ));

        // Bob is completely unaffected by Alice's per-user saturation.
        let _bob_s2 = mgr
            .create_session(bob, sid_b, dev_b, ws, res, now + TimeDelta::seconds(2), 60)
            .await
            .unwrap();
    }
}
