//! Async Axum HTTP router, protocol-level authentication & TOTP step-up
//! middleware, admin policy APIs, device public-key registry endpoints, and
//! secret-safe request/response handlers.

// Axum extractors (`State`, `Extension`, `Json`, `Path`, `Query`, `HeaderMap`) must be taken by value.
#![allow(clippy::needless_pass_by_value)]

use core::fmt;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::rejection::QueryRejection;
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, Extension, FromRequestParts, Path, Query, Request, State,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::trace::TraceLayer;
use uuid::Uuid;
use veil_core::crypto::{
    ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519VerifyingKey, SigningAlgorithm,
    encode_device_roster_transcript, encode_wkek_epoch_commitment_transcript,
    encode_workspace_authority_transcript, hash_device_roster_statement,
    hash_wkek_epoch_commitment, hash_workspace_authority_statement, sha256_digest,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519, DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768, DPOP_NONCE_LEN,
    build_device_self_pop_transcript,
};
use veil_core::storage::BlobId;
use veil_core::{
    DEFAULT_EDIT_LEASE_TTL_SECS, DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    MAX_EDIT_LEASE_TTL_SECS, MIN_EDIT_LEASE_TTL_SECS, ResourceId, UserId,
    WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId, is_workspace_manifest_resource_id,
};

use crate::audit::{AuditLogEntry, GENESIS_AUDIT_HASH, NewAuditEvent, verify_audit_chain_segment};
use crate::audit_checkpoint::{
    AUDIT_ROLLBACK_DETECTED_CODE, AuditCheckpointCoordinator, AuditCheckpointSink,
    AuditCheckpointSnapshotResponse, DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
    DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT, MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
    MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
};
use crate::auth::{
    AccountRole, AccountStatus, AccountSummary, AuthService, CredentialRotationResult,
    IssuedSession, SessionClaims,
};
use crate::capability::{
    CapabilityClaimInput, CapabilityPublicKeyResponse, CapabilitySigner, ExchangeSessionBinding,
    ExchangeSessionManager, ExchangeSessionStore, SignedCapabilityClaim,
};
use crate::config::ServerConfig;
use crate::dpop::{
    DEFAULT_DPOP_MAX_BODY_BYTES, DEVICE_ID_HEADER, DPOP_HEADER, DpopMaxBodyBytes, DpopNonceStore,
    InMemoryDpopNonceStore, VerifiedDevicePop, ensure_unique_auth_and_dpop_headers,
    extract_optional_trimmed_step_up_bytes, extract_trimmed_bearer_bytes, require_device_pop,
    require_device_pop_for_identity_roster, verify_http_dpop_proof,
};
use crate::error::ServerError;
use crate::health::HealthStatus;
use crate::keys::{
    BlobCommitmentRecord, BlobCommitmentSubmission, CommitResourceBlobInput,
    CommitResourceBlobLegacyCasInput, DeviceKeyStatus, DevicePublicKeyAlgorithm,
    DevicePublicKeyRecord, DeviceTrustPosture, HardwareIsolationPosture, OpaqueResourceRecord,
    WRAP_NONCE_LEN, WRAP_TAG_LEN, WkekEpochStatus, WorkspaceWrappedDekRecord,
    WrappedEnvelopeStatus, WrappedKeyEnvelopeRecord, decode_and_validate_ed25519_b64,
    decode_and_validate_kem_ciphertext_b64, decode_and_validate_mlkem768_b64,
    decode_and_validate_x25519_b64, decode_blob_commitment_signature_b64, decode_blob_sha256_hex,
    parse_blob_commitment_algorithm, parse_cipher_suite_input, parse_device_algorithm_input,
    parse_symmetric_wrap_algorithm_input, parse_wrap_algorithm_input, validate_classification_tags,
    validate_device_label, validate_workspace_wrapped_dek, validate_wrapped_envelope,
};
use crate::policy::{
    AbacCondition, AbacEffect, AbacRule, AccessMode, CapabilityConstraints, EvaluationContext,
    IpCidr, PolicyAction, PolicyDecision, PolicyPrincipal, PolicyScope, WorkspaceRole,
    WorkspaceRoleAssignment, evaluate_editor_team_pool_rotation_policy, evaluate_policy,
};
use crate::secret::{SecretString, constant_time_str_eq, generate_opaque_token};
use crate::signed_rosters::{
    AccountRootIdentitySummaryDto, AppendDeviceRosterRequest, AppendWorkspaceAuthorityRequest,
    DeviceRosterStatementDto, DeviceRosterStatementInput, PendingApprovalRecoveryContext,
    RegisterAccountRootRequest, ResetAccountRootRequest, WkekCommitmentSubmission,
    WkekEpochCommitmentDto, WkekEpochCommitmentInput, WorkspaceAuthorityStatementDto,
    WorkspaceAuthorityStatementInput, ct_eq_slice, map_authority_crypto_err, map_roster_crypto_err,
    map_wkek_crypto_err, parse_device_roster_statement_input,
    parse_phase1_signing_algorithm_and_pq_pk, parse_wkek_epoch_commitment_input,
    parse_workspace_authority_statement_input,
};
use crate::store::{
    AtomicRoleAssignmentRequest, AtomicRoleRevocationRequest, AuditStore, Clock,
    DEFAULT_DEVICE_LIST_LIMIT, DEFAULT_EDIT_LEASE_LIST_LIMIT, IdentityStore, InMemoryAuditStore,
    InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore, MAX_DEVICE_LIST_LIMIT,
    MAX_EDIT_LEASE_LIST_LIMIT, PolicyStore, PostgresAuditStore, PostgresDpopNonceStore,
    PostgresExchangeSessionStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore, StatusTransitionResult,
};
use crate::totp::{StepUpAssertionResponse, StepUpClaims, TotpEnrollmentPayload, TotpService};

/// HTTP request header carrying a fresh TOTP step-up assertion token.
pub const STEP_UP_HEADER: &str = "x-veil-step-up";

/// HTTP request header carrying the configured bootstrap secret for initial admin provisioning.
pub const BOOTSTRAP_TOKEN_HEADER: &str = "x-veil-bootstrap-token";

/// Canonical manifest of every `(HTTP_METHOD, PATH)` route registered by [`build_router`].
///
/// Verified by automated `OpenAPI` contract tests against `docs/openapi/veil-server-v1.json`.
pub const API_ROUTES: &[(&str, &str)] = &[
    // Public
    ("GET", "/v1/health"),
    ("GET", "/v1/keys/capability-public-key"),
    ("POST", "/v1/auth/register"),
    ("POST", "/v1/auth/login"),
    ("POST", "/v1/auth/refresh"),
    ("POST", "/v1/admin/bootstrap"),
    // Session-authenticated
    ("GET", "/v1/auth/me"),
    ("POST", "/v1/auth/logout"),
    ("POST", "/v1/auth/rotate-credentials"),
    ("POST", "/v1/auth/totp/enroll"),
    ("POST", "/v1/auth/totp/confirm"),
    ("POST", "/v1/auth/totp/verify"),
    ("GET", "/v1/devices"),
    ("GET", "/v1/workspaces/{workspace_id}/authority"),
    ("GET", "/v1/workspaces/{workspace_id}/wkek-commitment"),
    (
        "GET",
        "/v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster",
    ),
    // Zero-knowledge document edit leases (session + mandatory DPoP; inline TOTP step-up on force=true)
    (
        "POST",
        "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease",
    ),
    (
        "DELETE",
        "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease",
    ),
    (
        "GET",
        "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease",
    ),
    ("GET", "/v1/workspaces/{workspace_id}/edit-leases"),
    // Step-up-protected user key, device & signed-roster operations
    ("POST", "/v1/identity/root"),
    ("POST", "/v1/identity/roster"),
    ("POST", "/v1/workspaces/{workspace_id}/authority"),
    ("POST", "/v1/workspaces/{workspace_id}/wkek-commitment"),
    ("POST", "/v1/devices/enroll"),
    ("POST", "/v1/devices/{device_id}/revoke"),
    ("GET", "/v1/users/{user_id}/devices/public-keys"),
    ("POST", "/v1/keys/exchange/session"),
    ("GET", "/v1/keys/envelopes/{resource_id}"),
    ("POST", "/v1/keys/envelopes/retrieve"),
    ("POST", "/v1/keys/rotate"),
    (
        "POST",
        "/v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes",
    ),
    (
        "POST",
        "/v1/workspaces/{workspace_id}/resources/{resource_id}/share",
    ),
    (
        "POST",
        "/v1/workspaces/{workspace_id}/resources/{resource_id}/revoke",
    ),
    (
        "POST",
        "/v1/workspaces/{workspace_id}/resources/{resource_id}/commitment",
    ),
    // Admin account lifecycle, break-glass root reset & audit
    ("POST", "/v1/identity/root/reset"),
    ("POST", "/v1/admin/accounts"),
    ("GET", "/v1/admin/accounts/{user_id}"),
    ("POST", "/v1/admin/accounts/{user_id}/suspend"),
    ("POST", "/v1/admin/accounts/{user_id}/revoke"),
    ("POST", "/v1/admin/accounts/{user_id}/activate"),
    ("PUT", "/v1/admin/devices/{device_id}/posture"),
    ("PUT", "/v1/admin/devices/{device_id}/hardware-posture"),
    ("GET", "/v1/admin/audit-log"),
    ("GET", "/v1/admin/audit-log/checkpoint"),
    // Admin RBAC/ABAC policy management
    ("GET", "/v1/policies/{workspace_id}"),
    ("PUT", "/v1/policies/{workspace_id}"),
    ("GET", "/v1/policies/{workspace_id}/roles"),
    ("POST", "/v1/policies/{workspace_id}/roles"),
    ("POST", "/v1/policies/{workspace_id}/roles/revoke"),
    ("DELETE", "/v1/policies/{workspace_id}/roles/{user_id}"),
    ("GET", "/v1/policies/{workspace_id}/rules"),
    ("POST", "/v1/policies/{workspace_id}/rules"),
    ("PUT", "/v1/policies/{workspace_id}/rules/{rule_id}"),
    ("DELETE", "/v1/policies/{workspace_id}/rules/{rule_id}"),
];

/// Hard bucket cap for per-source public auth rate limiting to prevent IP-rotation OOM.
const MAX_AUTH_RATE_LIMIT_BUCKETS: usize = 16_384;

/// Hard bucket cap for per-principal denied-request audit throttling.
const MAX_AUDIT_DENIAL_THROTTLE_BUCKETS: usize = 8_192;

/// Hard bucket cap for per-(user, device) edit-lease rate limiting.
const MAX_EDIT_LEASE_RATE_LIMIT_BUCKETS: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AuthRateLimitKey {
    Ip(IpAddr),
    UnknownSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EditLeaseRateLimitKey {
    user_id: String,
    device_id: String,
}

/// Normalizes a client IP address for rate-limit bucketing:
/// - IPv4 addresses (and IPv4-mapped IPv6 addresses) are keyed by exact IPv4 address.
/// - Native IPv6 addresses are masked to their `/64` network prefix so `/128` interface-ID
///   rotation within a single allocation cannot bypass rate limits or saturate buckets.
fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let octets = v6.octets();
                IpAddr::V6(Ipv6Addr::from([
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                    octets[7], 0, 0, 0, 0, 0, 0, 0, 0,
                ]))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AuditDenialThrottleKey {
    actor_user_id: String,
    action: String,
    reason_code: String,
}

#[derive(Debug, Clone, Copy)]
struct WindowCounter {
    window_started_at: DateTime<Utc>,
    count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaturationPolicy {
    /// Reject new unseen keys with `Err(retry_after_secs)` when all buckets hold active
    /// windows instead of evicting active rate-limited buckets (fail-closed).
    FailClosed,
    /// Evict the oldest live bucket in O(1) when saturated (suitable for audit-denial
    /// throttling where shedding an older throttle bucket only permits writing an audit row).
    EvictOldest,
}

#[derive(Debug)]
struct LimiterInner<K> {
    map: HashMap<K, WindowCounter>,
    /// FIFO queue of `(key, window_started_at)` snapshots. Because `window_secs` is
    /// constant, entries expire in FIFO order under monotonic time, enabling amortized
    /// O(1) expiry pruning and O(1) oldest-bucket inspection without scanning `map`.
    order: VecDeque<(K, DateTime<Utc>)>,
}

#[derive(Debug)]
struct BoundedWindowLimiter<K> {
    max_per_window: u32,
    window_secs: i64,
    max_buckets: usize,
    saturation_policy: SaturationPolicy,
    inner: Mutex<LimiterInner<K>>,
}

impl<K> BoundedWindowLimiter<K>
where
    K: Eq + Hash + Clone,
{
    fn new(
        max_per_window: u32,
        window_secs: i64,
        max_buckets: usize,
        saturation_policy: SaturationPolicy,
    ) -> Self {
        Self {
            max_per_window: max_per_window.max(1),
            window_secs: window_secs.max(1),
            max_buckets: max_buckets.max(1),
            saturation_policy,
            inner: Mutex::new(LimiterInner {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn prune_expired_front(inner: &mut LimiterInner<K>, now: DateTime<Utc>, window: TimeDelta) {
        while let Some((front_key, queued_at)) = inner.order.front() {
            match inner.map.get(front_key) {
                None => {
                    inner.order.pop_front();
                }
                Some(current) if current.window_started_at != *queued_at => {
                    // Stale queue snapshot superseded by a refreshed window for the same key.
                    inner.order.pop_front();
                }
                Some(current)
                    if now >= current.window_started_at + window
                        || now < current.window_started_at =>
                {
                    if let Some((expired_key, _)) = inner.order.pop_front() {
                        inner.map.remove(&expired_key);
                    }
                }
                Some(_) => break,
            }
        }
    }

    fn compact_order_if_bloated(inner: &mut LimiterInner<K>, max_buckets: usize) {
        // Bound tombstones in `order` when hot keys repeatedly roll over windows while
        // older keys remain live. Triggering at 4x `max_buckets` ensures amortized O(1).
        let threshold = max_buckets.saturating_mul(4).max(16);
        if inner.order.len() >= threshold {
            let map = &inner.map;
            inner.order.retain(|(k, queued_at)| {
                map.get(k)
                    .is_some_and(|entry| entry.window_started_at == *queued_at)
            });
        }
    }

    fn check_and_record(&self, key: K, now: DateTime<Utc>) -> Result<(), u64> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let window = TimeDelta::seconds(self.window_secs);

        if let Some(entry) = inner.map.get_mut(&key) {
            if now >= entry.window_started_at + window || now < entry.window_started_at {
                entry.window_started_at = now;
                entry.count = 1;
                inner.order.push_back((key, now));
                Self::compact_order_if_bloated(&mut inner, self.max_buckets);
                return Ok(());
            }
            if entry.count >= self.max_per_window {
                let remaining = (entry.window_started_at + window - now)
                    .num_seconds()
                    .max(1);
                return Err(u64::try_from(remaining).unwrap_or(1));
            }
            entry.count = entry.count.saturating_add(1);
            return Ok(());
        }

        // Amortized O(1) FIFO expiry pruning before checking saturation.
        Self::prune_expired_front(&mut inner, now, window);

        if inner.map.len() >= self.max_buckets {
            match self.saturation_policy {
                SaturationPolicy::FailClosed => {
                    let retry_after = inner.order.front().map_or(1, |(_, started_at)| {
                        (*started_at + window - now).num_seconds().max(1)
                    });
                    return Err(u64::try_from(retry_after).unwrap_or(1));
                }
                SaturationPolicy::EvictOldest => {
                    if let Some((oldest_key, _)) = inner.order.pop_front() {
                        inner.map.remove(&oldest_key);
                    }
                }
            }
        }

        inner.map.insert(
            key.clone(),
            WindowCounter {
                window_started_at: now,
                count: 1,
            },
        );
        inner.order.push_back((key, now));
        Self::compact_order_if_bloated(&mut inner, self.max_buckets);
        Ok(())
    }

    #[cfg(test)]
    fn bucket_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .len()
    }
}

/// Shared application state injected into Axum handlers and middleware.
#[derive(Clone)]
pub struct AppState {
    /// Server configuration (with redacted secrets).
    pub config: Arc<ServerConfig>,
    /// Identity persistence backend (`PostgresIdentityStore` or `InMemoryIdentityStore`).
    pub store: Arc<dyn IdentityStore>,
    /// RBAC/ABAC policy persistence backend.
    pub policy_store: Arc<dyn PolicyStore>,
    /// Client public-key registry and wrapped-only key envelope persistence backend.
    pub key_vault: Arc<dyn KeyVaultStore>,
    /// Tamper-evident hash-chained audit log persistence backend.
    pub audit_store: Arc<dyn AuditStore>,
    /// Two-phase persist-then-anchor audit checkpoint coordinator (ADR-005 §3.5.4).
    pub audit_checkpoints: Arc<AuditCheckpointCoordinator>,
    /// Clock source (`SystemClock` or `TestClock`).
    pub clock: Arc<dyn Clock>,
    /// Identity and session service.
    pub auth: Arc<AuthService>,
    /// RFC 6238 TOTP MFA and step-up assertion service.
    pub totp: Arc<TotpService>,
    /// Ed25519 capability-signing service for authorized key envelope responses.
    pub capability_signer: Arc<CapabilitySigner>,
    /// Short-lived single-use ephemeral key-exchange session store.
    pub exchange_sessions: Arc<dyn ExchangeSessionStore>,
    /// Multi-replica single-use `DPoP` nonce replay cache (ADR-005 §3.3.2, §4.1).
    pub dpop_nonces: Arc<dyn DpopNonceStore>,
    /// Bounded per-source fixed-window rate limiter protecting public auth endpoints.
    auth_rate_limiter: Arc<BoundedWindowLimiter<AuthRateLimitKey>>,
    /// Bounded per-principal fixed-window throttler protecting `audit_log` from denial floods.
    audit_denial_throttler: Arc<BoundedWindowLimiter<AuditDenialThrottleKey>>,
    /// Bounded per-(user, device) fixed-window rate limiter protecting edit-lease endpoints.
    edit_lease_rate_limiter: Arc<BoundedWindowLimiter<EditLeaseRateLimitKey>>,
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.config)
            .field("store", &self.store)
            .field("policy_store", &self.policy_store)
            .field("key_vault", &self.key_vault)
            .field("audit_store", &self.audit_store)
            .field("audit_checkpoints", &self.audit_checkpoints)
            .field("clock", &self.clock)
            .field("auth", &self.auth)
            .field("totp", &self.totp)
            .field("capability_signer", &self.capability_signer)
            .field("exchange_sessions", &self.exchange_sessions)
            .field("dpop_nonces", &self.dpop_nonces)
            .field("auth_rate_limiter", &self.auth_rate_limiter)
            .field("audit_denial_throttler", &self.audit_denial_throttler)
            .field("edit_lease_rate_limiter", &self.edit_lease_rate_limiter)
            .finish()
    }
}

impl AppState {
    /// Constructs a wired [`AppState`] using default in-memory policy, key-vault,
    /// audit, exchange-session, and `DPoP` nonce stores alongside the supplied
    /// [`IdentityStore`] and [`Clock`].
    pub fn new(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let max_devices_per_user = config.max_devices_per_user;
        Self::with_stores(
            config,
            store,
            Arc::new(InMemoryPolicyStore::new()),
            Arc::new(InMemoryKeyVaultStore::with_max_devices_per_user(
                max_devices_per_user,
            )),
            Arc::new(InMemoryAuditStore::new()),
            clock,
        )
    }

    /// Constructs a fully wired [`AppState`] with explicit store implementations,
    /// a bounded in-memory [`ExchangeSessionManager`], and a bounded in-memory
    /// [`InMemoryDpopNonceStore`].
    pub fn with_stores(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        policy_store: Arc<dyn PolicyStore>,
        key_vault: Arc<dyn KeyVaultStore>,
        audit_store: Arc<dyn AuditStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let max_exchange_sessions = config.max_exchange_sessions;
        let max_exchange_sessions_per_user = config.max_exchange_sessions_per_user;
        Self::with_all_stores(
            config,
            store,
            policy_store,
            key_vault,
            audit_store,
            Arc::new(ExchangeSessionManager::with_limits(
                max_exchange_sessions,
                max_exchange_sessions_per_user,
            )),
            clock,
        )
    }

    /// Constructs a fully wired [`AppState`] with explicit store implementations
    /// including a custom [`ExchangeSessionStore`] and default in-memory [`InMemoryDpopNonceStore`].
    #[allow(clippy::too_many_arguments)]
    pub fn with_all_stores(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        policy_store: Arc<dyn PolicyStore>,
        key_vault: Arc<dyn KeyVaultStore>,
        audit_store: Arc<dyn AuditStore>,
        exchange_sessions: Arc<dyn ExchangeSessionStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        Self::with_all_stores_and_dpop(
            config,
            store,
            policy_store,
            key_vault,
            audit_store,
            exchange_sessions,
            Arc::new(InMemoryDpopNonceStore::new()),
            clock,
        )
    }

    /// Constructs a fully wired [`AppState`] with explicit store implementations
    /// including custom [`ExchangeSessionStore`] and [`DpopNonceStore`] backends.
    #[allow(clippy::too_many_arguments)]
    pub fn with_all_stores_and_dpop(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        policy_store: Arc<dyn PolicyStore>,
        key_vault: Arc<dyn KeyVaultStore>,
        audit_store: Arc<dyn AuditStore>,
        exchange_sessions: Arc<dyn ExchangeSessionStore>,
        dpop_nonces: Arc<dyn DpopNonceStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        if let Some(mem_key_vault) = key_vault.as_in_memory_key_vault_store() {
            if let Some(mem_identity) = store.as_in_memory_identity_store() {
                mem_identity.link_key_vault(mem_key_vault);
            }
            if let Some(mem_policy) = policy_store.as_in_memory_policy_store() {
                mem_policy.link_key_vault(mem_key_vault);
            }
        }
        if let (Some(mem_policy), Some(mem_identity)) = (
            policy_store.as_in_memory_policy_store(),
            store.as_in_memory_identity_store(),
        ) {
            mem_policy.link_identity(mem_identity);
        }
        let auth = Arc::new(AuthService::new(
            Arc::clone(&config),
            Arc::clone(&store),
            Arc::clone(&clock),
        )?);
        let totp = Arc::new(TotpService::new(
            Arc::clone(&config),
            Arc::clone(&store),
            Arc::clone(&clock),
        )?);
        let capability_signer = Arc::new(CapabilitySigner::from_config(&config)?);
        let audit_checkpoints = Arc::new(AuditCheckpointCoordinator::from_config(
            &config,
            Arc::clone(&audit_store),
            Arc::clone(&clock),
        )?);
        let auth_rate_limiter = Arc::new(BoundedWindowLimiter::new(
            config.auth_rate_limit_max_requests,
            config.auth_rate_limit_window_secs,
            MAX_AUTH_RATE_LIMIT_BUCKETS,
            SaturationPolicy::FailClosed,
        ));
        let audit_denial_throttler = Arc::new(BoundedWindowLimiter::new(
            config.audit_denial_burst,
            config.audit_denial_window_secs,
            MAX_AUDIT_DENIAL_THROTTLE_BUCKETS,
            SaturationPolicy::EvictOldest,
        ));
        let edit_lease_rate_limiter = Arc::new(BoundedWindowLimiter::new(
            config.edit_lease_rate_limit_max_requests,
            config.edit_lease_rate_limit_window_secs,
            MAX_EDIT_LEASE_RATE_LIMIT_BUCKETS,
            SaturationPolicy::FailClosed,
        ));
        Ok(Self {
            config,
            store,
            policy_store,
            key_vault,
            audit_store,
            audit_checkpoints,
            clock,
            auth,
            totp,
            capability_signer,
            exchange_sessions,
            dpop_nonces,
            auth_rate_limiter,
            audit_denial_throttler,
            edit_lease_rate_limiter,
        })
    }

    /// Overrides the external [`AuditCheckpointSink`] attached to [`Self::audit_checkpoints`]
    /// (primarily for deterministic integration tests injecting custom sinks).
    #[must_use]
    pub fn with_audit_checkpoint_sink(
        mut self,
        sink: Option<Arc<dyn AuditCheckpointSink>>,
    ) -> Self {
        self.audit_checkpoints = Arc::new(self.audit_checkpoints.with_sink(sink));
        self
    }

    /// Appends an audit event to the SHA-256 hash chain and evaluates Phase A
    /// audit-checkpoint triggers (DB-only, zero external I/O inside advisory lock).
    pub(crate) async fn record_audit_event(
        &self,
        event: NewAuditEvent,
    ) -> Result<AuditLogEntry, ServerError> {
        let is_high_severity = is_high_severity_audit_event(&event);
        let entry = self.audit_store.append_audit_event(event).await?;
        self.audit_checkpoints
            .on_audit_event_appended(entry.seq, is_high_severity)
            .await?;
        Ok(entry)
    }

    /// Constructs a production PostgreSQL-backed [`AppState`] sharing the
    /// migrated `PgPool` across identity, policy, key-vault, audit,
    /// multi-replica ephemeral exchange-session, and `DPoP` nonce stores.
    pub fn with_postgres(
        config: Arc<ServerConfig>,
        identity_store: Arc<PostgresIdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let pool = identity_store.pool().clone();
        let policy_store: Arc<dyn PolicyStore> = Arc::new(PostgresPolicyStore::new(pool.clone()));
        let key_vault: Arc<dyn KeyVaultStore> =
            Arc::new(PostgresKeyVaultStore::with_max_devices_per_user(
                pool.clone(),
                config.max_devices_per_user,
            ));
        let audit_store: Arc<dyn AuditStore> = Arc::new(PostgresAuditStore::new(pool.clone()));
        let exchange_sessions: Arc<dyn ExchangeSessionStore> =
            Arc::new(PostgresExchangeSessionStore::with_limits(
                pool.clone(),
                config.max_exchange_sessions,
                config.max_exchange_sessions_per_user,
            ));
        let dpop_nonces: Arc<dyn DpopNonceStore> = Arc::new(PostgresDpopNonceStore::new(pool));
        Self::with_all_stores_and_dpop(
            config,
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            exchange_sessions,
            dpop_nonces,
            clock,
        )
    }
}

fn is_high_severity_audit_event(event: &NewAuditEvent) -> bool {
    event.decision == "allow"
        && matches!(
            event.action.as_str(),
            "admin_bootstrap"
                | "account_revoke"
                | "device_revoke"
                | "device_posture_update"
                | "device_hardware_posture_update"
                | "policy_replace"
                | "policy_role_assign"
                | "policy_role_revoke"
                | "policy_rule_create"
                | "policy_rule_update"
                | "policy_rule_delete"
                | "key_revoke"
                | "identity_root_register"
                | "identity_roster_append"
                | "identity_root_reset"
                | "workspace_authority_append"
        )
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their IPv4 equivalent so
/// dual-stack listeners (`[::]`) and multi-hop proxy chains consistently match IPv4 trusted-proxy
/// CIDRs and IPv4 ABAC allow/deny rules.
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Trims ASCII horizontal whitespace (SP / HTAB) from a raw HTTP header byte slice.
pub(crate) fn trim_http_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Extracts the authoritative observed client IP address.
///
/// Security invariants:
/// 1. Every socket `peer_ip` and parsed forwarding header IP is canonicalized via
///    [`canonicalize_ip`] (converting IPv4-mapped IPv6 `::ffff:a.b.c.d` to `a.b.c.d`) before
///    `trusted_proxy_cidrs` evaluation and before returning.
/// 2. When `behind_tls_proxy` is `false`, all forwarding headers are ignored and canonicalized
///    `peer_ip` is returned.
/// 3. When `behind_tls_proxy` is `true`, forwarding headers are honored **only** when `peer_ip` is
///    present and matches `trusted_proxy_cidrs`; untrusted direct peers return `Some(canonical_peer)`
///    and missing `peer_ip` returns `None`.
/// 4. If one or more `X-Forwarded-For` headers are present, headers are walked **right to left**
///    at the raw byte-slice level (`as_bytes().rsplit(|&b| b == b',')`), decoding UTF-8 and
///    parsing `IpAddr` **only** for each token inspected from the right. The rightmost IP outside
///    `trusted_proxy_cidrs` is returned immediately so attacker-controlled leftmost bytes
///    (including HTTP/1.1 `obs-text` non-UTF-8 bytes) can never poison extraction. If any
///    inspected right-side token is empty, non-UTF-8, or unparseable, extraction fails closed to
///    `None` (never escalating to the trusted proxy's internal IP). `X-Real-IP` is ignored
///    whenever `X-Forwarded-For` is present.
/// 5. Only when no `X-Forwarded-For` header is present, a single valid `X-Real-IP` header from a
///    trusted proxy peer is accepted; duplicate, empty, non-UTF-8, or unparseable `X-Real-IP`
///    headers fail closed to `None`.
/// 6. When `behind_tls_proxy` is `true` and `peer_ip` matches `trusted_proxy_cidrs`, omitting both
///    `X-Forwarded-For` and `X-Real-IP` fails closed to `None` (unknown client IP) so IP-gated
///    ABAC policies never attribute the trusted reverse proxy's own socket IP to the client.
fn extract_client_ip(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    behind_tls_proxy: bool,
    trusted_proxy_cidrs: &[IpCidr],
) -> Option<IpAddr> {
    let canonical_peer = peer_ip.map(canonicalize_ip);
    if !behind_tls_proxy {
        return canonical_peer;
    }

    let peer = canonical_peer?;
    let is_trusted_proxy = |ip: IpAddr| trusted_proxy_cidrs.iter().any(|cidr| cidr.contains(ip));
    if !is_trusted_proxy(peer) {
        return Some(peer);
    }

    let xff_headers: Vec<&HeaderValue> = headers.get_all("x-forwarded-for").iter().collect();
    if !xff_headers.is_empty() {
        let mut leftmost_valid_trusted: Option<IpAddr> = None;
        for header_val in xff_headers.into_iter().rev() {
            for raw_token in header_val.as_bytes().rsplit(|&b| b == b',') {
                let trimmed = trim_http_ows(raw_token);
                if trimmed.is_empty() {
                    return None;
                }
                let Ok(token) = core::str::from_utf8(trimmed) else {
                    return None;
                };
                let Ok(parsed_ip) = token.parse::<IpAddr>() else {
                    return None;
                };
                let ip = canonicalize_ip(parsed_ip);
                if !is_trusted_proxy(ip) {
                    return Some(ip);
                }
                leftmost_valid_trusted = Some(ip);
            }
        }
        return leftmost_valid_trusted;
    }

    let mut real_ip_iter = headers.get_all("x-real-ip").iter();
    if let Some(first) = real_ip_iter.next() {
        if real_ip_iter.next().is_some() {
            return None;
        }
        let trimmed = trim_http_ows(first.as_bytes());
        if trimmed.is_empty() {
            return None;
        }
        let Ok(val) = core::str::from_utf8(trimmed) else {
            return None;
        };
        return val.parse::<IpAddr>().ok().map(canonicalize_ip);
    }

    None
}

/// Observed direct peer and authoritative client IP extractor.
///
/// Separates canonicalized socket `peer_ip` from forwarded `client_ip` so
/// ABAC and `/v1/auth/me` strictly inspect `abac_client_ip()`, while
/// admission rate limiting can fall back to `peer_ip` when forwarding
/// headers are absent in trusted-proxy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObservedClientIp {
    peer_ip: Option<IpAddr>,
    client_ip: Option<IpAddr>,
}

impl ObservedClientIp {
    const fn abac_client_ip(self) -> Option<IpAddr> {
        self.client_ip
    }

    const fn rate_limit_source_ip(self) -> Option<IpAddr> {
        match self.client_ip {
            Some(ip) => Some(ip),
            None => self.peer_ip,
        }
    }
}

impl FromRequestParts<AppState> for ObservedClientIp {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        let raw_peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        let peer_ip = raw_peer_ip.map(canonicalize_ip);
        let client_ip = extract_client_ip(
            &parts.headers,
            raw_peer_ip,
            state.config.behind_tls_proxy,
            &state.config.trusted_proxy_cidrs,
        );
        std::future::ready(Ok(Self { peer_ip, client_ip }))
    }
}

// ---------------------------------------------------------------------------
// Request & Response DTOs (all secret fields wrapped in SecretString)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    username: String,
    password: SecretString,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: SecretString,
}

#[derive(Debug, Deserialize)]
struct RefreshRequest {
    refresh_token: SecretString,
}

const MAX_LOGOUT_BODY_BYTES: usize = 4 * 1024;
const MAX_REFRESH_BODY_BYTES: usize = 4 * 1024;
const MAX_EDIT_LEASE_BODY_BYTES: usize = 4 * 1024;

#[derive(Debug, Deserialize)]
struct LogoutRequest {
    #[serde(default)]
    refresh_token: Option<SecretString>,
}

#[derive(Debug, Deserialize)]
struct RotateCredentialsRequest {
    current_password: SecretString,
    new_password: SecretString,
}

#[derive(Debug, Deserialize)]
struct TotpEnrollRequest {
    current_password: SecretString,
}

#[derive(Debug, Deserialize)]
struct TotpCodeRequest {
    code: SecretString,
}

#[derive(Debug, Deserialize)]
struct AdminCreateAccountRequest {
    username: String,
    password: SecretString,
    role: AccountRole,
}

#[derive(Debug, Deserialize)]
struct DeviceEnrollRequest {
    device_id: String,
    public_key_b64: String,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    public_key_mlkem768_b64: Option<String>,
    #[serde(default)]
    public_key_ed25519_b64: Option<String>,
    #[serde(default)]
    device_self_pop_ts_unix_secs: Option<i64>,
    #[serde(default)]
    device_self_pop_nonce_b64: Option<String>,
    #[serde(default)]
    device_self_pop_sig_b64: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateDevicePostureRequest {
    trust_posture: DeviceTrustPosture,
}

#[derive(Debug, Deserialize)]
struct UpdateDeviceHardwarePostureRequest {
    hardware_isolation_posture: HardwareIsolationPosture,
    #[serde(default)]
    attestation_reference: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeviceKeyResponse {
    device_id: String,
    user_id: String,
    public_key_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_mlkem768_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_ed25519_b64: Option<String>,
    algorithm: DevicePublicKeyAlgorithm,
    trust_posture: DeviceTrustPosture,
    hardware_isolation_posture: HardwareIsolationPosture,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    status: DeviceKeyStatus,
    enrolled_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<DateTime<Utc>>,
}

impl From<&DevicePublicKeyRecord> for DeviceKeyResponse {
    fn from(rec: &DevicePublicKeyRecord) -> Self {
        Self {
            device_id: rec.device_id.as_str().to_owned(),
            user_id: rec.user_id.as_str().to_owned(),
            public_key_b64: rec.public_key_b64(),
            public_key_mlkem768_b64: rec.public_key_mlkem768_b64(),
            public_key_ed25519_b64: rec.public_key_ed25519_b64(),
            algorithm: rec.algorithm,
            trust_posture: rec.trust_posture,
            hardware_isolation_posture: rec.hardware_isolation_posture,
            label: rec.label.clone(),
            status: rec.status,
            enrolled_at: rec.enrolled_at,
            revoked_at: rec.revoked_at,
        }
    }
}

#[derive(Debug, Deserialize)]
struct DeviceListQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    since_roster_seq: Option<u64>,
}

#[derive(Debug, Serialize)]
struct DeviceListResponse {
    devices: Vec<DeviceKeyResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_identity: Option<AccountRootIdentitySummaryDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roster_statement: Option<DeviceRosterStatementDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    roster_statements: Vec<DeviceRosterStatementDto>,
}

#[derive(Debug, Serialize)]
struct DeviceRevokeResponse {
    device_id: String,
    user_id: String,
    status: DeviceKeyStatus,
    revoked_at: DateTime<Utc>,
    revoked_envelopes: u64,
    #[serde(default)]
    affected_stale_workspace_ids: Vec<String>,
}

#[derive(Deserialize)]
struct WrappedEnvelopeInput {
    #[serde(default)]
    envelope_id: Option<Uuid>,
    recipient_user_id: String,
    recipient_device_id: String,
    key_version: u32,
    wrap_algorithm: String,
    payload_cipher_suite: String,
    ephemeral_public_key_b64: String,
    #[serde(default)]
    kem_ciphertext_b64: Option<String>,
    nonce_b64: String,
    wrapped_key_ciphertext_b64: String,
    integrity_tag_b64: String,
    aad_context_b64: String,
}

impl fmt::Debug for WrappedEnvelopeInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedEnvelopeInput")
            .field("envelope_id", &self.envelope_id)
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

#[derive(Serialize)]
struct WrappedKeyEnvelopeResponse {
    envelope_id: Uuid,
    workspace_id: String,
    resource_id: String,
    recipient_user_id: String,
    recipient_device_id: String,
    key_version: u32,
    wrap_algorithm: String,
    payload_cipher_suite: String,
    ephemeral_public_key_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    kem_ciphertext_b64: Option<String>,
    nonce_b64: String,
    wrapped_key_ciphertext_b64: String,
    integrity_tag_b64: String,
    aad_context_b64: String,
    status: WrappedEnvelopeStatus,
    created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for WrappedKeyEnvelopeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedKeyEnvelopeResponse")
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

impl From<&WrappedKeyEnvelopeRecord> for WrappedKeyEnvelopeResponse {
    fn from(rec: &WrappedKeyEnvelopeRecord) -> Self {
        Self {
            envelope_id: rec.envelope_id,
            workspace_id: rec.workspace_id.as_str().to_owned(),
            resource_id: rec.resource_id.as_str().to_owned(),
            recipient_user_id: rec.recipient_user_id.as_str().to_owned(),
            recipient_device_id: rec.recipient_device_id.as_str().to_owned(),
            key_version: rec.key_version,
            wrap_algorithm: rec.wrap_algorithm.as_str().to_owned(),
            payload_cipher_suite: rec.payload_cipher_suite.as_str().to_owned(),
            ephemeral_public_key_b64: BASE64_STANDARD.encode(rec.ephemeral_public_key),
            kem_ciphertext_b64: rec
                .kem_ciphertext
                .as_ref()
                .map(|bytes| BASE64_STANDARD.encode(bytes)),
            nonce_b64: BASE64_STANDARD.encode(rec.nonce),
            wrapped_key_ciphertext_b64: BASE64_STANDARD.encode(&rec.wrapped_key_ciphertext),
            integrity_tag_b64: BASE64_STANDARD.encode(rec.integrity_tag),
            aad_context_b64: BASE64_STANDARD.encode(&rec.aad_context),
            status: rec.status,
            created_at: rec.created_at,
            revoked_at: rec.revoked_at,
        }
    }
}

#[derive(Deserialize)]
struct WorkspaceWrappedDekInput {
    #[serde(default)]
    wrapped_dek_id: Option<Uuid>,
    key_version: u32,
    wk_version: u32,
    wrap_algorithm: String,
    payload_cipher_suite: String,
    nonce_b64: String,
    wrapped_dek_ciphertext_b64: String,
    integrity_tag_b64: String,
    aad_context_b64: String,
}

impl fmt::Debug for WorkspaceWrappedDekInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceWrappedDekInput")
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

#[derive(Serialize)]
struct WorkspaceWrappedDekResponse {
    wrapped_dek_id: Uuid,
    workspace_id: String,
    resource_id: String,
    key_version: u32,
    wk_version: u32,
    wrap_algorithm: String,
    payload_cipher_suite: String,
    nonce_b64: String,
    wrapped_dek_ciphertext_b64: String,
    integrity_tag_b64: String,
    aad_context_b64: String,
    status: WrappedEnvelopeStatus,
    created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for WorkspaceWrappedDekResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceWrappedDekResponse")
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

impl From<&WorkspaceWrappedDekRecord> for WorkspaceWrappedDekResponse {
    fn from(rec: &WorkspaceWrappedDekRecord) -> Self {
        Self {
            wrapped_dek_id: rec.wrapped_dek_id,
            workspace_id: rec.workspace_id.as_str().to_owned(),
            resource_id: rec.resource_id.as_str().to_owned(),
            key_version: rec.key_version,
            wk_version: rec.wk_version,
            wrap_algorithm: rec.wrap_algorithm.as_str().to_owned(),
            payload_cipher_suite: rec.payload_cipher_suite.as_str().to_owned(),
            nonce_b64: BASE64_STANDARD.encode(rec.nonce),
            wrapped_dek_ciphertext_b64: BASE64_STANDARD.encode(&rec.wrapped_dek_ciphertext),
            integrity_tag_b64: BASE64_STANDARD.encode(rec.integrity_tag),
            aad_context_b64: BASE64_STANDARD.encode(&rec.aad_context),
            status: rec.status,
            created_at: rec.created_at,
            revoked_at: rec.revoked_at,
        }
    }
}

const fn default_key_version_one() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
struct CreateResourceEnvelopesRequest {
    current_blob_id: String,
    #[serde(default = "default_key_version_one")]
    key_version: u32,
    #[serde(default)]
    classification_tags: Vec<String>,
    device_id: String,
    #[serde(default)]
    envelopes: Vec<WrappedEnvelopeInput>,
    #[serde(default)]
    workspace_wrapped_dek: Option<WorkspaceWrappedDekInput>,
    #[serde(default)]
    wkek_commitment: Option<WkekEpochCommitmentInput>,
    #[serde(default)]
    blob_ciphertext_sha256_hex: Option<String>,
    #[serde(default)]
    revision: Option<u64>,
    #[serde(default)]
    commitment_signature_algorithm: Option<String>,
    #[serde(default)]
    commitment_authority_seq: Option<u64>,
    #[serde(default)]
    commitment_signer_root_generation: Option<u64>,
    #[serde(default)]
    commitment_signer_roster_seq: Option<u64>,
    #[serde(default)]
    commitment_signature_b64: Option<String>,
    #[serde(default)]
    commitment_pq_signature_b64: Option<String>,
}

#[derive(Debug, Serialize)]
struct CreateResourceEnvelopesResponse {
    workspace_id: String,
    resource_id: String,
    current_blob_id: String,
    current_key_version: u32,
    classification_tags: Vec<String>,
    stored_envelopes: u64,
    envelope_ids: Vec<Uuid>,
    workspace_wrapped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_wrapped_dek_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wk_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wkek_commitment: Option<WkekEpochCommitmentDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_authority_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_root_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_roster_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_pq_signature_b64: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct CommitResourceBlobRequest {
    expected_blob_id: String,
    expected_key_version: u32,
    #[serde(default)]
    expected_blob_sha256_hex: Option<String>,
    #[serde(default)]
    expected_revision: Option<u64>,
    new_blob_id: String,
    #[serde(default)]
    new_blob_sha256_hex: Option<String>,
    #[serde(default)]
    new_revision: Option<u64>,
    #[serde(default)]
    commitment_signature_algorithm: Option<String>,
    #[serde(default)]
    commitment_authority_seq: Option<u64>,
    #[serde(default)]
    commitment_signer_root_generation: Option<u64>,
    #[serde(default)]
    commitment_signer_roster_seq: Option<u64>,
    #[serde(default)]
    commitment_signature_b64: Option<String>,
    #[serde(default)]
    commitment_pq_signature_b64: Option<String>,
}

#[derive(Debug, Serialize)]
struct CommitResourceBlobResponse {
    workspace_id: String,
    resource_id: String,
    current_blob_id: String,
    current_key_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_authority_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_root_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_roster_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_pq_signature_b64: Option<String>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct CreateExchangeSessionRequest {
    workspace_id: String,
    resource_id: String,
    device_id: String,
    #[serde(default)]
    client_ephemeral_public_key_b64: Option<String>,
    #[serde(default)]
    access_mode: Option<AccessMode>,
}

#[derive(Serialize)]
struct CreateExchangeSessionResponse {
    exchange_session_id: Uuid,
    retrieval_nonce: String,
    workspace_id: String,
    resource_id: String,
    device_id: String,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for CreateExchangeSessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateExchangeSessionResponse")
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

#[derive(Debug, Deserialize)]
struct RetrieveEnvelopesQuery {
    workspace_id: String,
    device_id: String,
    #[serde(default)]
    access_mode: Option<AccessMode>,
}

#[derive(Deserialize)]
struct RetrieveEnvelopesRequest {
    workspace_id: String,
    resource_id: String,
    device_id: String,
    exchange_session_id: Uuid,
    retrieval_nonce: String,
    #[serde(default)]
    access_mode: Option<AccessMode>,
}

impl fmt::Debug for RetrieveEnvelopesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetrieveEnvelopesRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("device_id", &self.device_id)
            .field("exchange_session_id", &self.exchange_session_id)
            .field("retrieval_nonce", &"[REDACTED]")
            .field("access_mode", &self.access_mode)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct ShareResourceEnvelopesRequest {
    device_id: String,
    envelopes: Vec<WrappedEnvelopeInput>,
}

#[derive(Debug, Serialize)]
struct ShareResourceEnvelopesResponse {
    workspace_id: String,
    resource_id: String,
    key_version: u32,
    shared_envelopes: u64,
    envelope_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
struct KeyRotateRequest {
    workspace_id: String,
    resource_id: String,
    new_blob_id: String,
    #[serde(alias = "target_key_version")]
    new_key_version: u32,
    #[serde(default)]
    expected_current_key_version: Option<u32>,
    device_id: String,
    #[serde(default)]
    envelopes: Vec<WrappedEnvelopeInput>,
    #[serde(default)]
    workspace_wrapped_dek: Option<WorkspaceWrappedDekInput>,
    #[serde(default)]
    require_pq: bool,
    #[serde(default)]
    wkek_commitment: Option<WkekEpochCommitmentInput>,
    #[serde(default)]
    new_blob_ciphertext_sha256_hex: Option<String>,
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    new_revision: Option<u64>,
    #[serde(default)]
    commitment_signature_algorithm: Option<String>,
    #[serde(default)]
    commitment_authority_seq: Option<u64>,
    #[serde(default)]
    commitment_signer_root_generation: Option<u64>,
    #[serde(default)]
    commitment_signer_roster_seq: Option<u64>,
    #[serde(default)]
    commitment_signature_b64: Option<String>,
    #[serde(default)]
    commitment_pq_signature_b64: Option<String>,
}

#[derive(Debug, Serialize)]
struct KeyRotateResponse {
    workspace_id: String,
    resource_id: String,
    current_blob_id: String,
    current_key_version: u32,
    revoked_previous_envelopes: u64,
    stored_new_envelopes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_previous_workspace_wrapped_deks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_wrapped_dek_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wk_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wkek_commitment: Option<WkekEpochCommitmentDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_authority_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_root_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_roster_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_pq_signature_b64: Option<String>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct RevokeResourceEnvelopesRequest {
    #[serde(default)]
    recipient_user_id: Option<String>,
    #[serde(default)]
    recipient_device_id: Option<String>,
    #[serde(default)]
    key_version: Option<u32>,
    #[serde(default)]
    revoke_all: bool,
    device_id: String,
}

#[derive(Debug, Serialize)]
struct RevokeResourceEnvelopesResponse {
    workspace_id: String,
    resource_id: String,
    revoked_envelopes: u64,
    revoked_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_field_names)]
struct UserDeviceKeysQuery {
    #[serde(default)]
    workspace_id: Option<String>,
    #[serde(default)]
    resource_id: Option<String>,
    device_id: String,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    since_roster_seq: Option<u64>,
}

#[derive(Debug, Serialize)]
struct UserDevicePublicKeyItem {
    device_id: String,
    user_id: String,
    public_key_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_mlkem768_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_ed25519_b64: Option<String>,
    algorithm: DevicePublicKeyAlgorithm,
    trust_posture: DeviceTrustPosture,
    hardware_isolation_posture: HardwareIsolationPosture,
    status: DeviceKeyStatus,
    enrolled_at: DateTime<Utc>,
}

impl From<&DevicePublicKeyRecord> for UserDevicePublicKeyItem {
    fn from(rec: &DevicePublicKeyRecord) -> Self {
        Self {
            device_id: rec.device_id.as_str().to_owned(),
            user_id: rec.user_id.as_str().to_owned(),
            public_key_b64: rec.public_key_b64(),
            public_key_mlkem768_b64: rec.public_key_mlkem768_b64(),
            public_key_ed25519_b64: rec.public_key_ed25519_b64(),
            algorithm: rec.algorithm,
            trust_posture: rec.trust_posture,
            hardware_isolation_posture: rec.hardware_isolation_posture,
            status: rec.status,
            enrolled_at: rec.enrolled_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct UserDevicePublicKeysResponse {
    user_id: String,
    devices: Vec<UserDevicePublicKeyItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_identity: Option<AccountRootIdentitySummaryDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roster_statement: Option<DeviceRosterStatementDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    roster_statements: Vec<DeviceRosterStatementDto>,
}

#[derive(Debug, Deserialize)]
struct AssignRoleRequest {
    user_id: String,
    #[serde(default)]
    resource_id: Option<String>,
    role: WorkspaceRole,
}

#[derive(Debug, Deserialize)]
struct RevokeRoleRequest {
    user_id: String,
    #[serde(default)]
    resource_id: Option<String>,
    #[serde(default)]
    workspace_only: bool,
}

#[derive(Debug, Deserialize, Default)]
struct RoleScopeQuery {
    #[serde(default)]
    resource_id: Option<String>,
    #[serde(default)]
    workspace_only: bool,
}

#[derive(Debug, Deserialize, Default)]
struct IncludeAllQuery {
    #[serde(default)]
    include_revoked: bool,
    #[serde(default)]
    include_disabled: bool,
}

#[derive(Debug, Deserialize, Default)]
struct AuditLogQuery {
    #[serde(default)]
    workspace_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AbacRuleInput {
    #[serde(default)]
    rule_id: Option<Uuid>,
    #[serde(default)]
    resource_id: Option<String>,
    effect: AbacEffect,
    #[serde(default)]
    priority: i32,
    condition: AbacCondition,
    #[serde(default)]
    capabilities: Option<CapabilityConstraints>,
    #[serde(default = "default_true")]
    enabled: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct ReplaceWorkspacePolicyRequest {
    rules: Vec<AbacRuleInput>,
}

#[derive(Debug, Serialize)]
struct RoleAssignmentResponse {
    workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<String>,
    user_id: String,
    role: WorkspaceRole,
    granted_by: String,
    granted_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<DateTime<Utc>>,
}

impl From<&WorkspaceRoleAssignment> for RoleAssignmentResponse {
    fn from(r: &WorkspaceRoleAssignment) -> Self {
        Self {
            workspace_id: r.workspace_id.as_str().to_owned(),
            resource_id: r.resource_id.as_ref().map(|id| id.as_str().to_owned()),
            user_id: r.user_id.as_str().to_owned(),
            role: r.role,
            granted_by: r.granted_by.as_str().to_owned(),
            granted_at: r.granted_at,
            revoked_at: r.revoked_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct AbacRuleResponse {
    rule_id: Uuid,
    workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<String>,
    effect: AbacEffect,
    priority: i32,
    condition: AbacCondition,
    #[serde(skip_serializing_if = "Option::is_none")]
    capabilities: Option<CapabilityConstraints>,
    enabled: bool,
    created_by: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<&AbacRule> for AbacRuleResponse {
    fn from(r: &AbacRule) -> Self {
        Self {
            rule_id: r.rule_id,
            workspace_id: r.workspace_id.as_str().to_owned(),
            resource_id: r.resource_id.as_ref().map(|id| id.as_str().to_owned()),
            effect: r.effect,
            priority: r.priority,
            condition: r.condition.clone(),
            capabilities: r.capabilities.clone(),
            enabled: r.enabled,
            created_by: r.created_by.as_str().to_owned(),
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkspacePolicyResponse {
    workspace_id: String,
    roles: Vec<RoleAssignmentResponse>,
    rules: Vec<AbacRuleResponse>,
}

#[derive(Debug, Serialize)]
struct WorkspaceRolesListResponse {
    workspace_id: String,
    roles: Vec<RoleAssignmentResponse>,
}

#[derive(Debug, Serialize)]
struct RoleRevokeResponse {
    workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<String>,
    user_id: String,
    revoked: bool,
    revoked_envelopes: u64,
}

#[derive(Debug, Serialize)]
struct AbacRulesListResponse {
    workspace_id: String,
    rules: Vec<AbacRuleResponse>,
}

#[derive(Debug, Serialize)]
struct AbacRuleDeleteResponse {
    workspace_id: String,
    rule_id: Uuid,
    deleted: bool,
}

#[derive(Debug, Serialize)]
struct AuditLogListResponse {
    verified_entries: u64,
    entries: Vec<AuditLogEntry>,
}

#[derive(Debug, Serialize)]
struct SessionProfileResponse {
    user_id: String,
    username: String,
    session_id: Uuid,
    role: AccountRole,
    totp_enrolled: bool,
    totp_verified: bool,
    expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed_client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_time_utc: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
struct AccountStatusResponse {
    user_id: String,
    status: AccountStatus,
    revoked_sessions: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_devices: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_envelopes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    affected_stale_workspace_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
struct KeyEnvelopeAccessResponse {
    workspace_id: String,
    resource_id: String,
    current_blob_id: String,
    current_key_version: u32,
    user_id: String,
    device_id: String,
    totp_verified: bool,
    totp_verified_at: DateTime<Utc>,
    envelopes: Vec<WrappedKeyEnvelopeResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_wrapped_dek: Option<WorkspaceWrappedDekResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_wk_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wkek_epoch_status: Option<WkekEpochStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wkek_stale_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wkek_stale_since: Option<DateTime<Utc>>,
    capability_claim: SignedCapabilityClaim,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    active_recipient_user_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    all_active_envelopes_pq_hybrid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wkek_commitment: Option<WkekEpochCommitmentDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_blob_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_authority_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_root_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_roster_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signer_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_signature_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment_pq_signature_b64: Option<String>,
}

#[derive(Debug, Default)]
struct OptionalBlobCommitmentWireFields {
    current_blob_sha256_hex: Option<String>,
    prev_blob_sha256_hex: Option<String>,
    current_revision: Option<u64>,
    commitment_signature_algorithm: Option<String>,
    commitment_authority_seq: Option<u64>,
    commitment_signer_user_id: Option<String>,
    commitment_signer_root_generation: Option<u64>,
    commitment_signer_roster_seq: Option<u64>,
    commitment_signer_device_id: Option<String>,
    commitment_signature_b64: Option<String>,
    commitment_pq_signature_b64: Option<String>,
}

impl OptionalBlobCommitmentWireFields {
    fn from_record(record: Option<&BlobCommitmentRecord>) -> Self {
        let Some(comm) = record else {
            return Self::default();
        };
        Self {
            current_blob_sha256_hex: Some(hex::encode(comm.current_blob_sha256)),
            prev_blob_sha256_hex: Some(hex::encode(comm.prev_blob_sha256)),
            current_revision: Some(comm.current_revision),
            commitment_signature_algorithm: Some(comm.signature_algorithm.as_str().to_owned()),
            commitment_authority_seq: Some(comm.authority_seq),
            commitment_signer_user_id: Some(comm.signer_user_id.as_str().to_owned()),
            commitment_signer_root_generation: Some(comm.signer_root_generation),
            commitment_signer_roster_seq: Some(comm.signer_roster_seq),
            commitment_signer_device_id: Some(comm.signer_device_id.as_str().to_owned()),
            commitment_signature_b64: Some(BASE64_STANDARD.encode(comm.signature)),
            commitment_pq_signature_b64: comm
                .pq_signature
                .as_deref()
                .map(|pq| BASE64_STANDARD.encode(pq)),
        }
    }
}

fn default_ed25519_sig_alg() -> String {
    SigningAlgorithm::Ed25519.as_str().to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterIdentityRootRequest {
    #[serde(default = "default_ed25519_sig_alg")]
    signature_algorithm: String,
    root_public_key_b64: String,
    #[serde(default)]
    pq_signing_pk_b64: Option<String>,
    genesis_statement: DeviceRosterStatementInput,
}

#[derive(Debug, Serialize)]
struct RegisterIdentityRootResponse {
    root_identity: AccountRootIdentitySummaryDto,
    roster_statement: DeviceRosterStatementDto,
}

#[derive(Debug, Serialize)]
struct AppendDeviceRosterResponse {
    root_identity: AccountRootIdentitySummaryDto,
    roster_statement: DeviceRosterStatementDto,
    activated_device_ids: Vec<String>,
    revoked_device_ids: Vec<String>,
    revoked_sessions: u64,
    revoked_envelopes: u64,
    affected_stale_workspace_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_bound_device_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetIdentityRootRequest {
    user_id: String,
    #[serde(default = "default_ed25519_sig_alg")]
    signature_algorithm: String,
    new_root_public_key_b64: String,
    #[serde(default)]
    new_pq_signing_pk_b64: Option<String>,
}

#[derive(Debug, Serialize)]
struct ResetIdentityRootResponse {
    root_identity: AccountRootIdentitySummaryDto,
    revoked_devices: u64,
    revoked_sessions: u64,
    revoked_envelopes: u64,
    affected_stale_workspace_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceAuthorityQuery {
    #[serde(default)]
    since_authority_seq: Option<u64>,
}

#[derive(Debug, Serialize)]
struct WorkspaceAuthorityChainResponse {
    workspace_id: String,
    latest_authority_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    genesis_wk_version: Option<u32>,
    statements: Vec<WorkspaceAuthorityStatementDto>,
}

#[derive(Debug, Serialize)]
struct AppendWorkspaceAuthorityResponse {
    statement: WorkspaceAuthorityStatementDto,
    removed_user_ids: Vec<String>,
    revoked_envelopes: u64,
    wkek_marked_stale: bool,
    affected_stale_workspace_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WkekCommitmentQuery {
    #[serde(default)]
    wk_version: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct HistoricalSignerRosterQuery {
    #[serde(default)]
    root_generation: Option<u64>,
    #[serde(default)]
    since_roster_seq: Option<u64>,
}

#[derive(Debug, Serialize)]
struct HistoricalSignerRosterResponse {
    workspace_id: String,
    user_id: String,
    statements: Vec<DeviceRosterStatementDto>,
}

// ---------------------------------------------------------------------------
// Router Construction
// ---------------------------------------------------------------------------

/// Builds the complete Axum HTTP router for `veil-server` with secret-safe
/// tracing, security headers, session authentication, admin authorization, and
/// mandatory protocol-level TOTP step-up enforcement on sensitive routes.
pub fn build_router(state: AppState) -> Router {
    let public_routes = Router::new()
        .route("/v1/health", get(health_handler))
        .route(
            "/v1/keys/capability-public-key",
            get(capability_public_key_handler),
        )
        .route("/v1/auth/register", post(register_handler))
        .route("/v1/auth/login", post(login_handler))
        .route(
            "/v1/auth/refresh",
            post(refresh_handler).layer(DefaultBodyLimit::max(MAX_REFRESH_BODY_BYTES)),
        )
        .route(
            "/v1/auth/logout",
            post(logout_handler).layer(DefaultBodyLimit::max(MAX_LOGOUT_BODY_BYTES)),
        )
        .route("/v1/admin/bootstrap", post(bootstrap_admin_handler));

    let session_routes = Router::new()
        .route("/v1/auth/me", get(me_handler))
        .route(
            "/v1/auth/rotate-credentials",
            post(rotate_credentials_handler),
        )
        .route("/v1/auth/totp/enroll", post(totp_enroll_handler))
        .route("/v1/auth/totp/confirm", post(totp_confirm_handler))
        .route("/v1/auth/totp/verify", post(totp_verify_handler))
        .route("/v1/devices", get(list_devices_handler))
        .route(
            "/v1/workspaces/{workspace_id}/authority",
            get(get_workspace_authority_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/wkek-commitment",
            get(get_wkek_commitment_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster",
            get(get_historical_signer_roster_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Secret-safe HTTP tracing: logs ONLY method, path (no query string), status, and latency.
    // Never logs Authorization, X-Veil-Step-Up, X-Veil-Bootstrap-Token, or request/response bodies.
    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(|request: &axum::http::Request<axum::body::Body>| {
            tracing::info_span!(
                "http_request",
                method = %request.method(),
                path = %request.uri().path(),
            )
        })
        .on_request(|_request: &axum::http::Request<axum::body::Body>, _span: &tracing::Span| {})
        .on_response(
            |response: &axum::http::Response<axum::body::Body>,
             latency: Duration,
             _span: &tracing::Span| {
                tracing::info!(
                    status = response.status().as_u16(),
                    latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
                    "completed request"
                );
            },
        );

    Router::new()
        .merge(public_routes)
        .merge(session_routes)
        .merge(edit_lease_routes(&state))
        .merge(admin_routes(&state))
        .merge(sensitive_routes(&state))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .layer(trace_layer)
        .with_state(state)
}

fn edit_lease_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route(
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease",
            get(get_edit_lease_handler)
                .post(acquire_edit_lease_handler)
                .delete(release_edit_lease_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/edit-leases",
            get(list_workspace_edit_leases_handler),
        )
        // Innermost: DPoP verification (reads SessionClaims from require_session; binds optional X-Veil-Step-Up bytes)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_device_pop,
        ))
        // Body size limit (4 KiB) honored by BOTH require_device_pop and Axum extractors
        .route_layer(Extension(DpopMaxBodyBytes(MAX_EDIT_LEASE_BODY_BYTES)))
        .route_layer(DefaultBodyLimit::max(MAX_EDIT_LEASE_BODY_BYTES))
        // Outermost: Session authentication (extracts Bearer token, inserts SessionClaims)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ))
}

fn admin_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/v1/admin/accounts", post(admin_create_account_handler))
        .route(
            "/v1/admin/accounts/{user_id}",
            get(admin_get_account_handler),
        )
        .route(
            "/v1/admin/accounts/{user_id}/suspend",
            post(admin_suspend_account_handler),
        )
        .route(
            "/v1/admin/accounts/{user_id}/revoke",
            post(admin_revoke_account_handler),
        )
        .route(
            "/v1/admin/accounts/{user_id}/activate",
            post(admin_activate_account_handler),
        )
        .route(
            "/v1/admin/devices/{device_id}/posture",
            put(admin_update_device_posture_handler),
        )
        .route(
            "/v1/admin/devices/{device_id}/hardware-posture",
            put(admin_update_device_hardware_posture_handler),
        )
        .route("/v1/admin/audit-log", get(admin_list_audit_log_handler))
        .route(
            "/v1/admin/audit-log/checkpoint",
            get(admin_get_audit_checkpoint_handler),
        )
        .route(
            "/v1/identity/root/reset",
            post(admin_reset_identity_root_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_audit_anchoring_grace_window,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_device_pop,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn(require_admin))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ))
}

#[allow(clippy::too_many_lines)]
fn sensitive_routes(state: &AppState) -> Router<AppState> {
    // Sensitive operational flows gated behind protocol-level TOTP step-up MFA
    // and per-request Ed25519 DPoP (Stories #16, #19, #21, #22, #182): key envelope
    // lifecycle, ephemeral key exchange, key rotation, sharing, revocation, and device revocation.
    let sensitive_user_routes = Router::new()
        .route("/v1/identity/root", post(register_identity_root_handler))
        .route(
            "/v1/workspaces/{workspace_id}/authority",
            post(append_workspace_authority_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/wkek-commitment",
            post(publish_wkek_commitment_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes",
            post(create_resource_envelopes_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/share",
            post(share_resource_envelopes_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/revoke",
            post(revoke_resource_envelopes_handler),
        )
        .route(
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/commitment",
            post(commit_resource_blob_handler),
        )
        .route(
            "/v1/keys/exchange/session",
            post(create_exchange_session_handler),
        )
        .route(
            "/v1/keys/envelopes/{resource_id}",
            get(get_key_envelopes_handler),
        )
        .route(
            "/v1/keys/envelopes/retrieve",
            post(retrieve_key_envelopes_handler),
        )
        .route("/v1/keys/rotate", post(rotate_keys_handler))
        .route(
            "/v1/users/{user_id}/devices/public-keys",
            get(get_user_device_public_keys_handler),
        )
        .route(
            "/v1/devices/{device_id}/revoke",
            post(revoke_device_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_audit_anchoring_grace_window,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_device_pop,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Dedicated ADR-005 §3.3.3 scoped `pending_approval` DPoP middleware wired ONLY
    // on `POST /v1/identity/roster` for `#124` recovery-activation.
    let identity_roster_routes = Router::new()
        .route("/v1/identity/roster", post(append_device_roster_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_audit_anchoring_grace_window,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_device_pop_for_identity_roster,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Device enrollment uses inline `device_self_pop_sig_b64` verification (ADR-005 §3.3.3)
    // because the newly enrolling device has no `device_public_keys` row yet.
    let enroll_device_routes = Router::new()
        .route("/v1/devices/enroll", post(enroll_device_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_audit_anchoring_grace_window,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Workspace membership role routes allow Global Admin OR Workspace Owner/Admin
    // (`PolicyAction::WorkspaceManage`) with mandatory fresh TOTP step-up MFA + DPoP.
    let sensitive_workspace_role_routes = Router::new()
        .route(
            "/v1/policies/{workspace_id}/roles",
            get(list_workspace_roles_handler).post(assign_workspace_role_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/roles/revoke",
            post(revoke_workspace_role_post_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/roles/{user_id}",
            delete(revoke_workspace_role_delete_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_audit_anchoring_grace_window,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_device_pop,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Sensitive administrative policy endpoints require Admin role + fresh TOTP step-up MFA + DPoP (#18, #182).
    let sensitive_policy_routes = Router::new()
        .route(
            "/v1/policies/{workspace_id}",
            get(get_workspace_policy_handler).put(replace_workspace_policy_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/rules",
            get(list_abac_rules_handler).post(create_abac_rule_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/rules/{rule_id}",
            put(update_abac_rule_handler).delete(delete_abac_rule_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_audit_anchoring_grace_window,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_device_pop,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn(require_admin))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    Router::new()
        .merge(sensitive_user_routes)
        .merge(identity_roster_routes)
        .merge(enroll_device_routes)
        .merge(sensitive_workspace_role_routes)
        .merge(sensitive_policy_routes)
}

/// Innermost fail-closed middleware enforcing the external audit checkpoint anchoring grace
/// window (ADR-005 §3.5.4) on audit-protected write mutations while keeping all read routes,
/// `GET /v1/admin/audit-log/checkpoint`, and read-only key-retrieval POSTs accessible.
async fn enforce_audit_anchoring_grace_window(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, ServerError> {
    let is_mutation = matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    let path = request.uri().path();
    let is_read_only_post =
        path == "/v1/keys/exchange/session" || path == "/v1/keys/envelopes/retrieve";
    if is_mutation && !is_read_only_post {
        state
            .audit_checkpoints
            .ensure_anchoring_within_grace()
            .await?;
    }
    Ok(next.run(request).await)
}

// ---------------------------------------------------------------------------
// Protocol-Level Middleware
// ---------------------------------------------------------------------------

async fn security_headers_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if state.config.behind_tls_proxy {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
    }

    response
}

/// Authenticates the `Authorization: Bearer <token>` header, verifies live
/// session and account status, and attaches [`SessionClaims`] to the request.
pub async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ServerError> {
    let raw_token = extract_bearer_token(request.headers())?;
    let claims = state.auth.authenticate_access_token(raw_token).await?;
    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}

/// Rejects authenticated non-admin callers with deterministic `403 ADMIN_REQUIRED`.
pub async fn require_admin(request: Request, next: Next) -> Result<Response, ServerError> {
    let claims = request
        .extensions()
        .get::<SessionClaims>()
        .ok_or(ServerError::SessionInvalid)?;
    if claims.role != AccountRole::Admin {
        return Err(ServerError::AdminRequired);
    }
    Ok(next.run(request).await)
}

async fn validate_inline_totp_step_up(
    state: &AppState,
    claims: &SessionClaims,
    headers: &HeaderMap,
) -> Result<StepUpClaims, ServerError> {
    ensure_unique_auth_and_dpop_headers(headers)?;
    let header_name = HeaderName::from_static(STEP_UP_HEADER);
    let raw_step_up = headers
        .get(&header_name)
        .and_then(|val| val.to_str().ok())
        .map(str::trim);
    state
        .totp
        .validate_step_up_token(&claims.user_id, claims.session_id, raw_step_up)
        .await
}

/// Protocol-level TOTP MFA step-up enforcement middleware.
///
/// Rejects sensitive requests unless the authenticated user has confirmed TOTP
/// enrollment and presents a valid, unexpired, session-bound step-up token in
/// the `X-Veil-Step-Up` header.
pub async fn require_totp_step_up(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ServerError> {
    ensure_unique_auth_and_dpop_headers(request.headers())?;

    let mut claims = request
        .extensions()
        .get::<SessionClaims>()
        .cloned()
        .ok_or(ServerError::SessionInvalid)?;

    let step_up = validate_inline_totp_step_up(&state, &claims, request.headers()).await?;

    claims.totp_verified = true;
    claims.totp_verified_at = Some(step_up.verified_at);
    request.extensions_mut().insert(claims);
    request.extensions_mut().insert(step_up);

    Ok(next.run(request).await)
}

fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Result<&str, ServerError> {
    ensure_unique_auth_and_dpop_headers(headers)?;
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .ok_or(ServerError::SessionInvalid)?;
    let value = auth_header
        .to_str()
        .map_err(|_| ServerError::SessionInvalid)?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .ok_or(ServerError::SessionInvalid)?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// Public & Authentication Handlers (Story #15)
// ---------------------------------------------------------------------------

#[allow(clippy::unused_async)] // Axum route handlers must be async
async fn health_handler(State(state): State<AppState>) -> Json<HealthStatus> {
    Json(HealthStatus::with_tls_proxy(
        true,
        state.config.behind_tls_proxy,
    ))
}

fn enforce_auth_rate_limit(
    state: &AppState,
    observed_ip: ObservedClientIp,
) -> Result<(), ServerError> {
    let key = observed_ip
        .rate_limit_source_ip()
        .map(normalize_rate_limit_ip)
        .map_or(AuthRateLimitKey::UnknownSource, AuthRateLimitKey::Ip);
    state
        .auth_rate_limiter
        .check_and_record(key, state.clock.now())
        .map_err(|retry_after_secs| ServerError::TooManyRequests {
            code: "AUTH_RATE_LIMITED",
            message: "too many authentication requests from this source; retry later".to_owned(),
            retry_after_secs,
        })
}

fn parse_device_pagination(
    limit: Option<u32>,
    offset: Option<u64>,
) -> Result<(u32, u64), ServerError> {
    if limit == Some(0) {
        return Err(ServerError::BadRequest {
            code: "INVALID_PAGINATION",
            message: "limit must be a positive integer".to_owned(),
        });
    }
    let effective_limit = limit
        .unwrap_or(DEFAULT_DEVICE_LIST_LIMIT)
        .min(MAX_DEVICE_LIST_LIMIT);
    let effective_offset = offset.unwrap_or(0);
    if i64::try_from(effective_offset).is_err() {
        return Err(ServerError::BadRequest {
            code: "INVALID_PAGINATION",
            message: "offset out of range".to_owned(),
        });
    }
    Ok((effective_limit, effective_offset))
}

async fn append_denied_audit_event(
    state: &AppState,
    event: NewAuditEvent,
) -> Result<bool, ServerError> {
    let key = AuditDenialThrottleKey {
        actor_user_id: event.actor_user_id.as_str().to_owned(),
        action: event.action.clone(),
        reason_code: event.reason_code.clone(),
    };
    if let Err(retry_after_secs) = state
        .audit_denial_throttler
        .check_and_record(key, event.occurred_at)
    {
        tracing::warn!(
            actor_user_id = %event.actor_user_id,
            action = %event.action,
            reason_code = %event.reason_code,
            retry_after_secs,
            "throttled repeated denied-request audit event"
        );
        return Ok(false);
    }
    state.record_audit_event(event).await?;
    Ok(true)
}

async fn register_handler(
    State(state): State<AppState>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<RegisterRequest>,
) -> Result<impl IntoResponse, ServerError> {
    enforce_auth_rate_limit(&state, observed_ip)?;
    let summary = state
        .auth
        .register(&payload.username, &payload.password, AccountRole::User)
        .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn bootstrap_admin_handler(
    State(state): State<AppState>,
    observed_ip: ObservedClientIp,
    headers: axum::http::HeaderMap,
    Json(payload): Json<RegisterRequest>,
) -> Result<impl IntoResponse, ServerError> {
    enforce_auth_rate_limit(&state, observed_ip)?;
    let Some(expected) = state.config.admin_bootstrap_token.as_ref() else {
        return Err(ServerError::Forbidden(
            "admin bootstrap is disabled".to_owned(),
        ));
    };

    let provided = headers
        .get(HeaderName::from_static(BOOTSTRAP_TOKEN_HEADER))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !constant_time_str_eq(provided, expected.expose_secret()) {
        return Err(ServerError::Unauthorized(
            "invalid bootstrap token".to_owned(),
        ));
    }

    state
        .audit_checkpoints
        .ensure_anchoring_within_grace()
        .await?;

    let summary = state
        .auth
        .bootstrap_initial_admin(&payload.username, &payload.password)
        .await?;
    let actor_user_id = UserId::new(summary.user_id.clone())?;
    state
        .record_audit_event(NewAuditEvent::new(
            state.clock.now(),
            actor_user_id,
            "admin_bootstrap",
            "allow",
            "BOOTSTRAPPED",
            json!({ "role": "admin" }),
        ))
        .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn login_handler(
    State(state): State<AppState>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<IssuedSession>, ServerError> {
    enforce_auth_rate_limit(&state, observed_ip)?;
    let session = state
        .auth
        .login(&payload.username, &payload.password)
        .await?;
    Ok(Json(session))
}

async fn refresh_handler(
    State(state): State<AppState>,
    observed_ip: ObservedClientIp,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<IssuedSession>, ServerError> {
    enforce_auth_rate_limit(&state, observed_ip)?;
    ensure_unique_auth_and_dpop_headers(&headers)?;

    let body = axum::body::to_bytes(body, MAX_REFRESH_BODY_BYTES)
        .await
        .map_err(|err| {
            ServerError::PayloadTooLarge(format!(
                "request body exceeded maximum allowed size of {MAX_REFRESH_BODY_BYTES} bytes: {err}"
            ))
        })?;

    let payload: RefreshRequest =
        serde_json::from_slice(&body).map_err(|_| ServerError::BadRequest {
            code: "INVALID_REQUEST",
            message: "invalid refresh request payload".to_owned(),
        })?;

    let (account, session) = state
        .auth
        .inspect_refresh_session(&payload.refresh_token)
        .await?;

    let device_id_name = HeaderName::from_static(DEVICE_ID_HEADER);
    let dpop_name = HeaderName::from_static(DPOP_HEADER);
    let has_device_id = headers.contains_key(&device_id_name);
    let has_dpop = headers.contains_key(&dpop_name);

    let dpop_verified = if session.device_id.is_some() || has_device_id || has_dpop {
        let step_up_bytes = extract_optional_trimmed_step_up_bytes(&headers)?;
        // ADR-005 §3.3.1: on `POST /v1/auth/refresh`, `Authorization` is absent, so
        // `raw_access_token_utf8` is `b""` (`SHA-256(b"")`) while the refresh token
        // is cryptographically bound via `SHA-256(raw_request_body_bytes)`.
        let _verified = verify_http_dpop_proof(
            &state,
            &method,
            &uri,
            &headers,
            b"",
            step_up_bytes,
            &body,
            session.session_id,
            &session.user_id,
            session.device_id.as_ref(),
        )
        .await?;
        true
    } else {
        false
    };

    let rotated = state
        .auth
        .rotate_verified_refresh_session(&account, &session, &payload.refresh_token, !dpop_verified)
        .await?;
    Ok(Json(rotated))
}

async fn me_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    observed_ip: ObservedClientIp,
) -> Result<Json<SessionProfileResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let totp_enrolled = state
        .store
        .find_totp_enrollment(&claims.user_id)
        .await?
        .is_some_and(|rec| rec.confirmed);

    Ok(Json(SessionProfileResponse {
        user_id: claims.user_id.as_str().to_owned(),
        username: claims.username,
        session_id: claims.session_id,
        role: claims.role,
        totp_enrolled,
        totp_verified: claims.totp_verified,
        expires_at: claims.expires_at,
        observed_client_ip: client_ip.map(|ip| ip.to_string()),
        server_time_utc: Some(state.clock.now()),
    }))
}

async fn logout_handler(
    State(state): State<AppState>,
    observed_ip: ObservedClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ServerError> {
    enforce_auth_rate_limit(&state, observed_ip)?;
    if body.len() > MAX_LOGOUT_BODY_BYTES {
        return Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            message: "logout request payload too large".to_owned(),
        });
    }

    let refresh_token = if body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        let payload: LogoutRequest =
            serde_json::from_slice(&body).map_err(|_| ServerError::BadRequest {
                code: "INVALID_REQUEST",
                message: "invalid logout request payload".to_owned(),
            })?;
        payload.refresh_token
    };

    let raw_access = if headers.contains_key(header::AUTHORIZATION) {
        Some(extract_bearer_token(&headers)?)
    } else {
        None
    };

    state
        .auth
        .logout_with_credentials(raw_access, refresh_token.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_credentials_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    observed_ip: ObservedClientIp,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<CredentialRotationResult>, ServerError> {
    ensure_unique_auth_and_dpop_headers(&headers)?;
    enforce_auth_rate_limit(&state, observed_ip)?;

    let body = axum::body::to_bytes(body, DEFAULT_DPOP_MAX_BODY_BYTES)
        .await
        .map_err(|err| {
            ServerError::PayloadTooLarge(format!(
                "request body exceeded maximum allowed size of {DEFAULT_DPOP_MAX_BODY_BYTES} bytes: {err}"
            ))
        })?;

    let device_id_name = HeaderName::from_static(DEVICE_ID_HEADER);
    let dpop_name = HeaderName::from_static(DPOP_HEADER);
    let has_device_id = headers.contains_key(&device_id_name);
    let has_dpop = headers.contains_key(&dpop_name);

    match (has_device_id, has_dpop) {
        (true, true) => {
            let bearer_bytes = extract_trimmed_bearer_bytes(&headers)?;
            let step_up_bytes = extract_optional_trimmed_step_up_bytes(&headers)?;
            let _verified = verify_http_dpop_proof(
                &state,
                &method,
                &uri,
                &headers,
                bearer_bytes,
                step_up_bytes,
                &body,
                claims.session_id,
                &claims.user_id,
                claims.device_id.as_ref(),
            )
            .await?;
        }
        (true, false) | (false, true) => {
            return Err(ServerError::DpopProofMissing);
        }
        (false, false) => {
            // ADR-005 §3.3.3: `POST /v1/auth/rotate-credentials` MUST require valid DPoP
            // whenever `VEIL_REQUIRE_DEVICE_POP=true`, OR `sessions.device_id IS NOT NULL`,
            // OR the account has `>= 1` active device with `public_key_ed25519 IS NOT NULL`.
            if state.config.require_device_pop || claims.device_id.is_some() {
                return Err(ServerError::DpopProofMissing);
            }
            let summary = state
                .key_vault
                .summarize_user_active_dpop_devices(&claims.user_id)
                .await?;
            if summary.active_ed25519_devices >= 1 {
                return Err(ServerError::DpopProofMissing);
            }
        }
    }

    let payload: RotateCredentialsRequest =
        serde_json::from_slice(&body).map_err(|_| ServerError::BadRequest {
            code: "INVALID_REQUEST",
            message: "invalid rotate-credentials request payload".to_owned(),
        })?;

    let totp_enrolled = state
        .store
        .find_totp_enrollment(&claims.user_id)
        .await?
        .is_some_and(|rec| rec.confirmed);

    let step_up_assertion_id = if totp_enrolled {
        let header_name = HeaderName::from_static(STEP_UP_HEADER);
        let raw_step_up = headers
            .get(&header_name)
            .and_then(|val| val.to_str().ok())
            .map(str::trim);
        let step_up = state
            .totp
            .validate_step_up_token(&claims.user_id, claims.session_id, raw_step_up)
            .await?;
        Some(step_up.assertion_id)
    } else {
        None
    };

    let result = state
        .auth
        .rotate_credentials(
            &claims,
            &payload.current_password,
            &payload.new_password,
            step_up_assertion_id,
        )
        .await?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// TOTP Provisioning & Verification Handlers (Story #16)
// ---------------------------------------------------------------------------

async fn totp_enroll_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<TotpEnrollRequest>,
) -> Result<Json<TotpEnrollmentPayload>, ServerError> {
    enforce_auth_rate_limit(&state, observed_ip)?;

    if state
        .store
        .find_totp_enrollment(&claims.user_id)
        .await?
        .is_some_and(|rec| rec.confirmed)
    {
        return Err(ServerError::Conflict {
            code: "TOTP_ALREADY_ENROLLED",
            message: "TOTP MFA is already enrolled and confirmed for this account".to_owned(),
        });
    }

    let expected_credentials_version = state
        .auth
        .verify_current_password(&claims.user_id, &payload.current_password)
        .await?;
    let payload = state
        .totp
        .begin_enrollment(
            &claims.user_id,
            &claims.username,
            claims.session_id,
            expected_credentials_version,
        )
        .await?;
    Ok(Json(payload))
}

async fn totp_confirm_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Json(payload): Json<TotpCodeRequest>,
) -> Result<Json<StepUpAssertionResponse>, ServerError> {
    let assertion = state
        .totp
        .confirm_enrollment(
            &claims.user_id,
            &claims.username,
            claims.session_id,
            &payload.code,
        )
        .await?;
    Ok(Json(assertion))
}

async fn totp_verify_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Json(payload): Json<TotpCodeRequest>,
) -> Result<Json<StepUpAssertionResponse>, ServerError> {
    let assertion = state
        .totp
        .verify_step_up(
            &claims.user_id,
            &claims.username,
            claims.session_id,
            &payload.code,
        )
        .await?;
    Ok(Json(assertion))
}

// ---------------------------------------------------------------------------
// Administrative Account Lifecycle & Audit Handlers (Stories #15, #18, #21)
// ---------------------------------------------------------------------------

async fn admin_create_account_handler(
    State(state): State<AppState>,
    Json(payload): Json<AdminCreateAccountRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let summary = state
        .auth
        .register(&payload.username, &payload.password, payload.role)
        .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn admin_get_account_handler(
    State(state): State<AppState>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountSummary>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let summary = state.auth.get_account_summary(&user_id).await?;
    Ok(Json(summary))
}

async fn admin_suspend_account_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountStatusResponse>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let StatusTransitionResult {
        status,
        revoked_sessions,
    } = state
        .auth
        .set_account_status(&actor, &user_id, AccountStatus::Suspended)
        .await?;
    Ok(Json(AccountStatusResponse {
        user_id: user_id.as_str().to_owned(),
        status,
        revoked_sessions,
        revoked_devices: None,
        revoked_envelopes: None,
        affected_stale_workspace_ids: Vec::new(),
    }))
}

async fn admin_revoke_account_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountStatusResponse>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let now = state.clock.now();
    let revocation = state
        .key_vault
        .revoke_account_and_all_keys(&user_id, now)
        .await?;
    let affected_stale_workspace_ids: Vec<String> = revocation
        .affected_stale_workspace_ids
        .iter()
        .map(|ws| ws.as_str().to_owned())
        .collect();

    tracing::info!(
        actor_user_id = %actor.user_id,
        target_user_id = %user_id,
        new_status = AccountStatus::Revoked.as_db_str(),
        revoked_sessions = revocation.revoked_sessions,
        revoked_devices = revocation.revoked_devices,
        revoked_envelopes = revocation.revoked_envelopes,
        "atomically revoked account, sessions, devices, envelopes, and stale WKEKs"
    );

    state
        .record_audit_event(NewAuditEvent::new(
            now,
            actor.user_id,
            "account_revoke",
            "allow",
            "ACCOUNT_REVOKED",
            json!({
                "target_user_id": user_id.as_str(),
                "revoked_sessions": revocation.revoked_sessions,
                "revoked_devices": revocation.revoked_devices,
                "revoked_envelopes": revocation.revoked_envelopes,
                "affected_stale_workspace_ids": affected_stale_workspace_ids,
            }),
        ))
        .await?;

    Ok(Json(AccountStatusResponse {
        user_id: user_id.as_str().to_owned(),
        status: AccountStatus::Revoked,
        revoked_sessions: revocation.revoked_sessions,
        revoked_devices: Some(revocation.revoked_devices),
        revoked_envelopes: Some(revocation.revoked_envelopes),
        affected_stale_workspace_ids,
    }))
}

async fn admin_activate_account_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountStatusResponse>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let StatusTransitionResult {
        status,
        revoked_sessions,
    } = state
        .auth
        .set_account_status(&actor, &user_id, AccountStatus::Active)
        .await?;
    Ok(Json(AccountStatusResponse {
        user_id: user_id.as_str().to_owned(),
        status,
        revoked_sessions,
        revoked_devices: None,
        revoked_envelopes: None,
        affected_stale_workspace_ids: Vec::new(),
    }))
}

async fn admin_list_audit_log_handler(
    State(state): State<AppState>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<AuditLogListResponse>, ServerError> {
    let workspace_id = query.workspace_id.map(WorkspaceId::new).transpose()?;
    let verified_entries = state.audit_store.verify_chain().await?;
    let entries = state
        .audit_store
        .list_audit_entries(workspace_id.as_ref())
        .await?;
    Ok(Json(AuditLogListResponse {
        verified_entries,
        entries,
    }))
}

#[derive(Debug, Deserialize)]
struct AuditCheckpointQuery {
    #[serde(default)]
    since_seq: Option<i64>,
    #[serde(default)]
    anchor_checkpoint_id: Option<u64>,
    #[serde(default)]
    since_checkpoint_id: Option<u64>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    checkpoints_limit: Option<u32>,
}

#[allow(clippy::too_many_lines)]
async fn admin_get_audit_checkpoint_handler(
    State(state): State<AppState>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    Query(query): Query<AuditCheckpointQuery>,
) -> Result<Json<AuditCheckpointSnapshotResponse>, ServerError> {
    // ADR-005 §3.5.4 & §3.6: mandatory active per-request Ed25519 DPoP proof.
    let Some(Extension(pop)) = verified_pop else {
        return Err(ServerError::DpopProofMissing);
    };
    if pop.device.status != DeviceKeyStatus::Active {
        return Err(ServerError::DpopDeviceRevoked);
    }

    if query.since_seq.is_some_and(|s| s < 0) {
        return Err(ServerError::BadRequest {
            code: "INVALID_QUERY_PARAM",
            message: "since_seq must be >= 0".to_owned(),
        });
    }
    if query
        .anchor_checkpoint_id
        .is_some_and(|id| id == 0 || i64::try_from(id).is_err())
    {
        return Err(ServerError::BadRequest {
            code: "INVALID_QUERY_PARAM",
            message: "anchor_checkpoint_id must be >= 1 and fit in 64-bit signed integer"
                .to_owned(),
        });
    }
    if query
        .since_checkpoint_id
        .is_some_and(|id| id == 0 || i64::try_from(id).is_err())
    {
        return Err(ServerError::BadRequest {
            code: "INVALID_QUERY_PARAM",
            message: "since_checkpoint_id must be >= 1 and fit in 64-bit signed integer".to_owned(),
        });
    }

    let entries_limit = match query.limit {
        None => DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
        Some(v) if (1..=MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT).contains(&v) => v,
        Some(_) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_QUERY_PARAM",
                message: format!("limit must be within 1..={MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT}"),
            });
        }
    };
    let checkpoints_limit = match query.checkpoints_limit {
        None => DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        Some(v) if (1..=MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT).contains(&v) => v,
        Some(_) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_QUERY_PARAM",
                message: format!(
                    "checkpoints_limit must be within 1..={MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT}"
                ),
            });
        }
    };

    let snapshot = state
        .audit_store
        .read_audit_checkpoint_snapshot(
            query.since_seq,
            query.anchor_checkpoint_id,
            query.since_checkpoint_id,
            entries_limit,
            checkpoints_limit,
        )
        .await?;

    let effective_since_seq = query.since_seq.unwrap_or(0);
    if effective_since_seq == 0 {
        verify_audit_chain_segment(&snapshot.chain_entries_segment, 1, GENESIS_AUDIT_HASH)
            .map_err(|violation| ServerError::Conflict {
                code: AUDIT_ROLLBACK_DETECTED_CODE,
                message: format!("audit chain segment verification failed: {violation}"),
            })?;
    } else if effective_since_seq <= snapshot.head_seq {
        let Some(boundary_hash) = snapshot.segment_boundary_prev_hash else {
            return Err(ServerError::Conflict {
                code: AUDIT_ROLLBACK_DETECTED_CODE,
                message: format!(
                    "audit log missing boundary entry at since_seq {effective_since_seq}"
                ),
            });
        };
        let start_seq =
            effective_since_seq
                .checked_add(1)
                .ok_or_else(|| ServerError::BadRequest {
                    code: "INVALID_QUERY_PARAM",
                    message: "since_seq overflowed i64".to_owned(),
                })?;
        verify_audit_chain_segment(&snapshot.chain_entries_segment, start_seq, boundary_hash)
            .map_err(|violation| ServerError::Conflict {
                code: AUDIT_ROLLBACK_DETECTED_CODE,
                message: format!("audit chain segment verification failed: {violation}"),
            })?;
    }

    let signer = state.audit_checkpoints.signer();
    Ok(Json(AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: snapshot.head_seq,
        latest_checkpoint: snapshot
            .latest_checkpoint
            .as_ref()
            .map(crate::audit_checkpoint::AuditCheckpointRecord::to_dto),
        anchor_checkpoint: snapshot
            .anchor_checkpoint
            .as_ref()
            .map(crate::audit_checkpoint::AuditCheckpointRecord::to_dto),
        anchor_head_entry_hash_hex: snapshot.anchor_head_entry_hash.map(hex::encode),
        checkpoints: snapshot
            .checkpoints
            .iter()
            .map(crate::audit_checkpoint::AuditCheckpointRecord::to_dto)
            .collect(),
        chain_entries_segment: snapshot.chain_entries_segment,
        has_more_entries: snapshot.has_more_entries,
        has_more_checkpoints: snapshot.has_more_checkpoints,
    }))
}

async fn admin_update_device_posture_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_device_id): Path<String>,
    Json(payload): Json<UpdateDevicePostureRequest>,
) -> Result<Json<DeviceKeyResponse>, ServerError> {
    let device_id = DeviceId::new(raw_device_id)?;
    let now = state.clock.now();
    let updated = state
        .key_vault
        .update_device_trust_posture(&device_id, payload.trust_posture)
        .await?;

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "device_posture_update",
                "allow",
                "UPDATED",
                json!({
                    "target_user_id": updated.user_id.as_str(),
                    "trust_posture": updated.trust_posture.as_db_str(),
                }),
            )
            .with_device(Some(device_id)),
        )
        .await?;

    Ok(Json(DeviceKeyResponse::from(&updated)))
}

async fn admin_update_device_hardware_posture_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_device_id): Path<String>,
    Json(payload): Json<UpdateDeviceHardwarePostureRequest>,
) -> Result<Json<DeviceKeyResponse>, ServerError> {
    let device_id = DeviceId::new(raw_device_id)?;
    let attestation_reference = validate_device_label(payload.attestation_reference)?;
    let now = state.clock.now();
    let updated = state
        .key_vault
        .update_device_hardware_isolation_posture(&device_id, payload.hardware_isolation_posture)
        .await?;

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "device_hardware_posture_update",
                "allow",
                "UPDATED",
                json!({
                    "target_user_id": updated.user_id.as_str(),
                    "hardware_isolation_posture": updated.hardware_isolation_posture.as_db_str(),
                    "attestation_reference": attestation_reference,
                }),
            )
            .with_device(Some(device_id)),
        )
        .await?;

    Ok(Json(DeviceKeyResponse::from(&updated)))
}

// ---------------------------------------------------------------------------
// Client Device Public-Key Registry Handlers (Story #21)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
async fn enroll_device_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    headers: HeaderMap,
    Json(payload): Json<DeviceEnrollRequest>,
) -> Result<Json<DeviceKeyResponse>, ServerError> {
    ensure_unique_auth_and_dpop_headers(&headers)?;

    // ADR-005 §3.1.5: enrolling a new device requires a fresh unbound session so stolen
    // Bearer + TOTP from a device-bound session cannot inject an active attacker device.
    if claims.device_id.is_some() {
        return Err(ServerError::DpopSessionDeviceMismatch);
    }

    let device_id = DeviceId::new(payload.device_id)?;
    let public_key_x25519 = decode_and_validate_x25519_b64(&payload.public_key_b64)?;
    let algorithm = match payload.algorithm.as_deref() {
        Some(raw) => parse_device_algorithm_input(raw)?,
        None => DevicePublicKeyAlgorithm::X25519,
    };

    if state.config.require_pq_hybrid_kem && !algorithm.is_hybrid() {
        return Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            message:
                "server policy requires post-quantum hybrid `x25519-mlkem768` device enrollment"
                    .to_owned(),
        });
    }

    let public_key_mlkem768 = match (algorithm, payload.public_key_mlkem768_b64.as_deref()) {
        (DevicePublicKeyAlgorithm::X25519, None) => None,
        (DevicePublicKeyAlgorithm::X25519, Some(_)) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_PUBLIC_KEY",
                message:
                    "classical `x25519` device enrollment must not supply public_key_mlkem768_b64"
                        .to_owned(),
            });
        }
        (DevicePublicKeyAlgorithm::X25519MlKem768, Some(mlkem_b64)) => {
            Some(decode_and_validate_mlkem768_b64(mlkem_b64)?)
        }
        (DevicePublicKeyAlgorithm::X25519MlKem768, None) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_PUBLIC_KEY",
                message:
                    "hybrid `x25519-mlkem768` device enrollment requires public_key_mlkem768_b64"
                        .to_owned(),
            });
        }
    };

    let label = validate_device_label(payload.label)?;
    let now = state.clock.now();

    let public_key_ed25519 = if let Some(pk_ed25519_b64) = payload.public_key_ed25519_b64.as_deref()
    {
        let pk_ed25519 = decode_and_validate_ed25519_b64(pk_ed25519_b64)?;
        let ts_unix_secs = payload.device_self_pop_ts_unix_secs.ok_or_else(|| {
            ServerError::DpopProofInvalid(
                "device_self_pop_ts_unix_secs is required when public_key_ed25519_b64 is set"
                    .to_owned(),
            )
        })?;
        let nonce_b64 = payload
            .device_self_pop_nonce_b64
            .as_deref()
            .ok_or_else(|| {
                ServerError::DpopProofInvalid(
                    "device_self_pop_nonce_b64 is required when public_key_ed25519_b64 is set"
                        .to_owned(),
                )
            })?;
        let sig_b64 = payload.device_self_pop_sig_b64.as_deref().ok_or_else(|| {
            ServerError::DpopProofInvalid(
                "device_self_pop_sig_b64 is required when public_key_ed25519_b64 is set".to_owned(),
            )
        })?;

        if ts_unix_secs < 0 {
            return Err(ServerError::DpopProofInvalid(
                "device_self_pop_ts_unix_secs must be non-negative".to_owned(),
            ));
        }
        let max_skew_u64 = u64::try_from(state.config.dpop_max_skew_secs).unwrap_or(60);
        if now.timestamp().abs_diff(ts_unix_secs) > max_skew_u64 {
            return Err(ServerError::DpopClockSkewExceeded {
                server_time_utc: now,
            });
        }

        let nonce_vec = BASE64_STANDARD.decode(nonce_b64.trim()).map_err(|_| {
            ServerError::DpopProofInvalid(
                "device_self_pop_nonce_b64 is not valid standard Base64".to_owned(),
            )
        })?;
        let nonce: [u8; DPOP_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
            ServerError::DpopProofInvalid(format!(
                "device_self_pop_nonce_b64 must decode to exactly {DPOP_NONCE_LEN} bytes"
            ))
        })?;

        let sig_vec = BASE64_STANDARD.decode(sig_b64.trim()).map_err(|_| {
            ServerError::DpopProofInvalid(
                "device_self_pop_sig_b64 is not valid standard Base64".to_owned(),
            )
        })?;
        let sig_bytes: [u8; ED25519_SIGNATURE_LEN] = sig_vec.try_into().map_err(|_| {
            ServerError::DpopProofInvalid(format!(
                "device_self_pop_sig_b64 must decode to exactly {ED25519_SIGNATURE_LEN} bytes"
            ))
        })?;

        let bearer_bytes = extract_trimmed_bearer_bytes(&headers)?;
        let step_up_bytes = extract_optional_trimmed_step_up_bytes(&headers)?;
        let access_token_sha256 = sha256_digest(bearer_bytes);
        let step_up_sha256 = sha256_digest(step_up_bytes);

        let kem_alg_wire_id = match algorithm {
            DevicePublicKeyAlgorithm::X25519 => DEVICE_SELF_POP_KEM_ALG_X25519,
            DevicePublicKeyAlgorithm::X25519MlKem768 => DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
        };
        let transcript = build_device_self_pop_transcript(
            claims.user_id.as_str(),
            device_id.as_str(),
            kem_alg_wire_id,
            &public_key_x25519,
            public_key_mlkem768.as_deref().unwrap_or(&[]),
            &pk_ed25519,
            &access_token_sha256,
            &step_up_sha256,
            ts_unix_secs,
            &nonce,
        );

        // ADR-005 §3.3.2 & §3.3.3 Anti-Exhaustion DoS invariant:
        // Run `verify_strict` strictly BEFORE touching `DpopNonceStore` so forged
        // enrollment proofs never consume nonce-store capacity.
        let verifying_key = Ed25519VerifyingKey::try_from_bytes(pk_ed25519).map_err(|err| {
            ServerError::DpopProofInvalid(format!("invalid Ed25519 public key: {err}"))
        })?;
        verifying_key
            .verify_strict(&transcript, &Ed25519Signature::from_bytes(sig_bytes))
            .map_err(|_| {
                ServerError::DpopProofInvalid(
                    "device_self_pop_sig_b64 Ed25519 verification failed".to_owned(),
                )
            })?;

        // Pre-check per-user device quota BEFORE duplicate `device_id` existence (preserving
        // anti-probing order) and BEFORE nonce insertion so abusive accounts cannot burn
        // `DpopNonceStore` capacity by re-submitting existing `device_id`s or exceeding quota.
        let existing_devices = state.key_vault.list_user_devices(&claims.user_id).await?;
        if existing_devices.len() >= state.config.max_devices_per_user {
            return Err(ServerError::Conflict {
                code: "DEVICE_QUOTA_EXCEEDED",
                message: format!(
                    "account has reached the maximum of {} registered devices",
                    state.config.max_devices_per_user
                ),
            });
        }
        if state.key_vault.find_device_key(&device_id).await?.is_some() {
            return Err(ServerError::Conflict {
                code: "DEVICE_ID_CONFLICT",
                message: "device_id is already registered".to_owned(),
            });
        }

        let nonce_hash = sha256_digest(&nonce);
        let ttl_secs = state.config.dpop_max_skew_secs.saturating_mul(2);
        let expires_at = DateTime::from_timestamp(ts_unix_secs.saturating_add(ttl_secs), 0)
            .unwrap_or_else(|| now + TimeDelta::seconds(ttl_secs));
        state
            .dpop_nonces
            .check_and_insert_nonce(&device_id, nonce_hash, expires_at, now)
            .await?;

        Some(pk_ed25519)
    } else {
        if payload.device_self_pop_ts_unix_secs.is_some()
            || payload.device_self_pop_nonce_b64.is_some()
            || payload.device_self_pop_sig_b64.is_some()
        {
            return Err(ServerError::DpopProofInvalid(
                "device_self_pop_* fields require public_key_ed25519_b64".to_owned(),
            ));
        }
        // ADR-005 §3.3.3 & §4.2 Phase 2 one-way downgrade ratchet:
        // Never permit legacy (non-Ed25519) device enrollment when strict DPoP or strict
        // signed rosters are enabled, or once the account has ratcheted to 100% active v3 devices.
        if state.config.require_device_pop || state.config.require_signed_rosters {
            return Err(ServerError::DpopProofMissing);
        }
        let summary = state
            .key_vault
            .summarize_user_active_dpop_devices(&claims.user_id)
            .await?;
        if summary.active_devices >= 1 && summary.active_devices == summary.active_ed25519_devices {
            return Err(ServerError::DpopProofMissing);
        }
        None
    };

    // Server-controlled postures: self-service enrollment always starts as
    // `trust_posture = Trusted` and `hardware_isolation_posture = SoftwareOnly`
    // and can never self-assert `Managed` or hardware-enclave postures.
    // Elevating requires the admin-only / attested
    // `PUT /v1/admin/devices/{device_id}/posture` or
    // `PUT /v1/admin/devices/{device_id}/hardware-posture` endpoints.
    let record = DevicePublicKeyRecord {
        device_id: device_id.clone(),
        user_id: claims.user_id.clone(),
        public_key_x25519,
        public_key_mlkem768,
        public_key_ed25519,
        algorithm,
        trust_posture: DeviceTrustPosture::Trusted,
        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
        label,
        status: DeviceKeyStatus::Active,
        enrolled_at: now,
        revoked_at: None,
    };

    let persisted = state.key_vault.register_device_key(record).await?;

    // Bind an unbound session to the newly enrolled v3 Ed25519 device (ADR-005 §3.3.3)
    // STRICTLY when the persisted device status is `Active` (NEVER bind a `PendingApproval`
    // device prior to `RSK_u`-signed roster activation).
    if persisted.status == DeviceKeyStatus::Active
        && persisted.public_key_ed25519.is_some()
        && claims.device_id.is_none()
    {
        state
            .store
            .bind_session_device(claims.session_id, &claims.user_id, &persisted.device_id)
            .await?;
    }

    let mut audit_meta = json!({
        "algorithm": persisted.algorithm.as_db_str(),
        "status": persisted.status.as_db_str(),
        "trust_posture": persisted.trust_posture.as_db_str(),
        "hardware_isolation_posture": persisted.hardware_isolation_posture.as_db_str(),
        "public_key_sha256": persisted.fingerprint_hex(),
    });
    if let (Some(mlkem_fp), Some(obj)) = (
        persisted.public_key_mlkem768_fingerprint_hex(),
        audit_meta.as_object_mut(),
    ) {
        obj.insert(
            "public_key_mlkem768_sha256".to_owned(),
            serde_json::Value::String(mlkem_fp),
        );
    }
    if let (Some(ed25519_fp), Some(obj)) = (
        persisted.public_key_ed25519_fingerprint_hex(),
        audit_meta.as_object_mut(),
    ) {
        obj.insert(
            "public_key_ed25519_sha256".to_owned(),
            serde_json::Value::String(ed25519_fp),
        );
    }

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "device_enroll",
                "allow",
                "ENROLLED",
                audit_meta,
            )
            .with_device(Some(device_id)),
        )
        .await?;

    Ok(Json(DeviceKeyResponse::from(&persisted)))
}

async fn load_user_root_and_roster_metadata(
    state: &AppState,
    user_id: &UserId,
    since_roster_seq: Option<u64>,
) -> Result<
    (
        Option<AccountRootIdentitySummaryDto>,
        Option<DeviceRosterStatementDto>,
        Vec<DeviceRosterStatementDto>,
    ),
    ServerError,
> {
    if let Some(seq) = since_roster_seq
        && i64::try_from(seq).is_err()
    {
        return Err(ServerError::BadRequest {
            code: "INVALID_QUERY",
            message: "since_roster_seq exceeds supported range".to_owned(),
        });
    }
    let Some(root) = state.key_vault.find_account_root_identity(user_id).await? else {
        return Ok((None, None, Vec::new()));
    };
    let root_dto = AccountRootIdentitySummaryDto::from(&root);
    let all_for_gen = state
        .key_vault
        .list_device_roster_statements(user_id, Some(root.root_generation), None)
        .await?;
    let latest_dto = all_for_gen
        .last()
        .map(DeviceRosterStatementDto::from_record)
        .transpose()?;
    let mut statement_dtos = Vec::new();
    for rec in &all_for_gen {
        if since_roster_seq.is_none_or(|since| rec.roster_seq > since) {
            statement_dtos.push(DeviceRosterStatementDto::from_record(rec)?);
        }
    }
    Ok((Some(root_dto), latest_dto, statement_dtos))
}

async fn list_devices_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Query(query): Query<DeviceListQuery>,
) -> Result<Json<DeviceListResponse>, ServerError> {
    let (limit, offset) = parse_device_pagination(query.limit, query.offset)?;
    let page = state
        .key_vault
        .list_user_devices_paginated(&claims.user_id, false, limit, offset)
        .await?;
    let (root_identity, roster_statement, roster_statements) =
        load_user_root_and_roster_metadata(&state, &claims.user_id, query.since_roster_seq).await?;
    Ok(Json(DeviceListResponse {
        devices: page.devices.iter().map(DeviceKeyResponse::from).collect(),
        next_offset: page.next_offset,
        truncated: page.has_more.then_some(true),
        root_identity,
        roster_statement,
        roster_statements,
    }))
}

async fn revoke_device_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_device_id): Path<String>,
) -> Result<Json<DeviceRevokeResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let device_id = DeviceId::new(raw_device_id)?;
    let now = state.clock.now();
    let Some(existing) = state.key_vault.find_device_key(&device_id).await? else {
        // Record a denied audit event uniformly on nonexistent device_id lookups too so
        // Postgres audit-insert latency cannot leak whether a foreign device_id exists.
        append_denied_audit_event(
            &state,
            NewAuditEvent::new(
                now,
                claims.user_id,
                "device_revoke",
                "deny",
                "DEVICE_NOT_FOUND",
                json!({
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(device_id)),
        )
        .await?;
        return Err(ServerError::NotFound("device key not found".to_owned()));
    };

    if existing.user_id != claims.user_id && claims.role != AccountRole::Admin {
        append_denied_audit_event(
            &state,
            NewAuditEvent::new(
                now,
                claims.user_id,
                "device_revoke",
                "deny",
                "DEVICE_OWNERSHIP_MISMATCH",
                json!({
                    "target_user_id": existing.user_id.as_str(),
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(device_id)),
        )
        .await?;
        // Return a uniform 404 identical to a nonexistent device_id so non-admin
        // callers cannot probe whether a foreign device exists in another account.
        return Err(ServerError::NotFound("device key not found".to_owned()));
    }

    // Defense-in-depth alongside `require_device_pop` Trigger (2): never revoke a
    // v3 Ed25519 device (self-service or GlobalAdmin) without a verified DPoP proof.
    if verified_pop.is_none()
        && existing.public_key_ed25519.is_some()
        && (existing.user_id == claims.user_id || claims.role == AccountRole::Admin)
    {
        return Err(ServerError::DpopProofMissing);
    }

    // Both `PostgresKeyVaultStore::revoke_device_key` and linked
    // `InMemoryKeyVaultStore::revoke_device_key` atomically cascade-revoke bound
    // sessions and step-up assertions in strict Level 4 -> Level 5 order.
    let result = state.key_vault.revoke_device_key(&device_id, now).await?;
    let affected_stale_workspace_ids: Vec<String> = result
        .affected_stale_workspace_ids
        .iter()
        .map(|ws| ws.as_str().to_owned())
        .collect();

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "device_revoke",
                "allow",
                "REVOKED",
                json!({
                    "target_user_id": result.user_id.as_str(),
                    "revoked_envelopes": result.revoked_envelopes,
                    "affected_stale_workspace_ids": affected_stale_workspace_ids,
                }),
            )
            .with_device(Some(device_id)),
        )
        .await?;

    Ok(Json(DeviceRevokeResponse {
        device_id: result.device_id.as_str().to_owned(),
        user_id: result.user_id.as_str().to_owned(),
        status: DeviceKeyStatus::Revoked,
        revoked_at: result.revoked_at,
        revoked_envelopes: result.revoked_envelopes,
        affected_stale_workspace_ids,
    }))
}

// ---------------------------------------------------------------------------
// Admin RBAC & ABAC Policy APIs (Story #18)
// ---------------------------------------------------------------------------

async fn get_workspace_policy_handler(
    State(state): State<AppState>,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<IncludeAllQuery>,
) -> Result<Json<WorkspacePolicyResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let role_bindings = state
        .policy_store
        .list_role_assignments(&workspace_id, query.include_revoked)
        .await?;
    let abac_rules = state
        .policy_store
        .list_abac_rules(&workspace_id, query.include_disabled)
        .await?;
    Ok(Json(WorkspacePolicyResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        roles: role_bindings
            .iter()
            .map(RoleAssignmentResponse::from)
            .collect(),
        rules: abac_rules.iter().map(AbacRuleResponse::from).collect(),
    }))
}

async fn replace_workspace_policy_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<ReplaceWorkspacePolicyRequest>,
) -> Result<Json<AbacRulesListResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();
    let mut rules = Vec::with_capacity(payload.rules.len());
    for item in payload.rules {
        rules.push(build_abac_rule(&workspace_id, &actor.user_id, now, item)?);
    }

    let persisted = state
        .policy_store
        .replace_workspace_abac_rules(&workspace_id, rules)
        .await?;
    let rule_ids: Vec<Uuid> = persisted.iter().map(|r| r.rule_id).collect();

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_replace",
                "allow",
                "UPDATED",
                json!({
                    "rule_count": persisted.len(),
                    "rule_ids": rule_ids,
                }),
            )
            .with_workspace(Some(workspace_id.clone())),
        )
        .await?;

    Ok(Json(AbacRulesListResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        rules: persisted.iter().map(AbacRuleResponse::from).collect(),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkspaceRoleManagerPrivilege {
    GlobalAdmin,
    WorkspaceOwner,
    WorkspaceAdmin,
}

async fn authorize_workspace_role_manager(
    state: &AppState,
    actor: &SessionClaims,
    step_up: &StepUpClaims,
    client_ip: Option<IpAddr>,
    pop_device: Option<&DevicePublicKeyRecord>,
    workspace_id: &WorkspaceId,
    now: DateTime<Utc>,
) -> Result<WorkspaceRoleManagerPrivilege, ServerError> {
    if actor.role == AccountRole::Admin {
        return Ok(WorkspaceRoleManagerPrivilege::GlobalAdmin);
    }

    let scope = PolicyScope::Workspace {
        workspace_id: workspace_id.clone(),
    };
    let decision = evaluate_request_policy(
        state,
        actor,
        Some(step_up),
        client_ip,
        pop_device,
        PolicyAction::WorkspaceManage,
        &scope,
        Vec::new(),
        now,
    )
    .await?;

    match decision {
        PolicyDecision::Allow { .. } => {
            let assignments = state
                .policy_store
                .list_user_role_assignments(workspace_id, &actor.user_id)
                .await?;
            let highest_ws_role = assignments
                .iter()
                .filter(|r| r.resource_id.is_none() && r.revoked_at.is_none())
                .map(|r| r.role)
                .max();
            match highest_ws_role {
                Some(WorkspaceRole::Owner) => Ok(WorkspaceRoleManagerPrivilege::WorkspaceOwner),
                Some(WorkspaceRole::Admin) => Ok(WorkspaceRoleManagerPrivilege::WorkspaceAdmin),
                _ => Err(ServerError::AdminRequired),
            }
        }
        PolicyDecision::Deny {
            reason,
            matched_rule_ids,
        } => {
            let _ = audit_policy_denial(
                state,
                actor,
                pop_device,
                &scope,
                PolicyAction::WorkspaceManage,
                reason,
                &matched_rule_ids,
                client_ip,
                now,
            )
            .await?;
            Err(ServerError::AdminRequired)
        }
    }
}

async fn assign_workspace_role_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<AssignRoleRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_device = verified_pop.as_ref().map(|Extension(pop)| &pop.device);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let target_user_id = UserId::new(payload.user_id)?;
    let resource_id = payload.resource_id.map(ResourceId::new).transpose()?;
    let now = state.clock.now();

    let privilege = authorize_workspace_role_manager(
        &state,
        &actor,
        &step_up,
        client_ip,
        pop_device,
        &workspace_id,
        now,
    )
    .await?;

    if resource_id
        .as_ref()
        .is_some_and(|res_id| is_workspace_manifest_resource_id(res_id.as_str()))
    {
        return Err(ServerError::BadRequest {
            code: "RESERVED_MANIFEST_RESOURCE_ID",
            message: "resource-scoped roles cannot be assigned to the workspace manifest; assign a workspace-level role instead".to_owned(),
        });
    }

    // ADR-005 §3.2.1: Lock out unsigned workspace-level role grants once the workspace has
    // a signed authority chain OR when global `VEIL_REQUIRE_SIGNED_ROSTERS=true`.
    if resource_id.is_none()
        && (state.config.require_signed_rosters
            || state
                .policy_store
                .has_workspace_authority(&workspace_id)
                .await?)
    {
        return Err(ServerError::Conflict {
            code: "SIGNED_AUTHORITY_REQUIRED",
            message: "workspace-level membership mutations require a signed WorkspaceAuthorityStatement via POST /v1/workspaces/{workspace_id}/authority".to_owned(),
        });
    }

    if privilege == WorkspaceRoleManagerPrivilege::WorkspaceAdmin
        && payload.role == WorkspaceRole::Owner
    {
        return Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            message: "only workspace owners or global administrators may grant the owner role"
                .to_owned(),
        });
    }

    if state
        .store
        .find_account_by_id(&target_user_id)
        .await?
        .is_none()
    {
        return Err(ServerError::NotFound(
            "target user account not found".to_owned(),
        ));
    }

    let binding = WorkspaceRoleAssignment {
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
        user_id: target_user_id.clone(),
        role: payload.role,
        granted_by: actor.user_id.clone(),
        granted_at: now,
        revoked_at: None,
    };

    let persisted = state
        .policy_store
        .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
            actor_is_global_admin: privilege == WorkspaceRoleManagerPrivilege::GlobalAdmin,
            assignment: binding,
        })
        .await?;
    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_role_assign",
                "allow",
                "ASSIGNED",
                json!({
                    "target_user_id": target_user_id.as_str(),
                    "role": persisted.role.as_db_str(),
                }),
            )
            .with_device(pop_device.map(|d| d.device_id.clone()))
            .with_workspace(Some(workspace_id))
            .with_resource(resource_id),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(RoleAssignmentResponse::from(&persisted)),
    ))
}

async fn list_workspace_roles_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<IncludeAllQuery>,
) -> Result<Json<WorkspaceRolesListResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_device = verified_pop.as_ref().map(|Extension(pop)| &pop.device);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();
    let _ = authorize_workspace_role_manager(
        &state,
        &actor,
        &step_up,
        client_ip,
        pop_device,
        &workspace_id,
        now,
    )
    .await?;

    let roles = state
        .policy_store
        .list_role_assignments(&workspace_id, query.include_revoked)
        .await?;
    Ok(Json(WorkspaceRolesListResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        roles: roles.iter().map(RoleAssignmentResponse::from).collect(),
    }))
}

struct RoleRevokeTarget {
    workspace_id: WorkspaceId,
    resource_id: Option<ResourceId>,
    target_user_id: UserId,
    workspace_only: bool,
}

async fn revoke_manifest_envelopes_for_user(
    state: &AppState,
    target_user_id: &UserId,
    workspace_id: &WorkspaceId,
    now: DateTime<Utc>,
) -> Result<u64, ServerError> {
    let mut manifest_revoked = 0u64;
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let res_id = ResourceId::new(manifest_id)?;
        manifest_revoked = manifest_revoked.saturating_add(
            state
                .key_vault
                .revoke_user_envelopes_in_scope(target_user_id, workspace_id, Some(&res_id), now)
                .await?,
        );
    }
    Ok(manifest_revoked)
}

async fn revoke_workspace_role_delete_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path((raw_workspace_id, raw_user_id)): Path<(String, String)>,
    Query(query): Query<RoleScopeQuery>,
) -> Result<Json<RoleRevokeResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_device = verified_pop.as_ref().map(|Extension(pop)| &pop.device);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let target_user_id = UserId::new(raw_user_id)?;
    let resource_id = query.resource_id.map(ResourceId::new).transpose()?;
    execute_role_revocation(
        &state,
        &actor,
        &step_up,
        client_ip,
        pop_device,
        RoleRevokeTarget {
            workspace_id,
            resource_id,
            target_user_id,
            workspace_only: query.workspace_only,
        },
    )
    .await
}

async fn revoke_workspace_role_post_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<RevokeRoleRequest>,
) -> Result<Json<RoleRevokeResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_device = verified_pop.as_ref().map(|Extension(pop)| &pop.device);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let target_user_id = UserId::new(payload.user_id)?;
    let resource_id = payload.resource_id.map(ResourceId::new).transpose()?;
    execute_role_revocation(
        &state,
        &actor,
        &step_up,
        client_ip,
        pop_device,
        RoleRevokeTarget {
            workspace_id,
            resource_id,
            target_user_id,
            workspace_only: payload.workspace_only,
        },
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn execute_role_revocation(
    state: &AppState,
    actor: &SessionClaims,
    step_up: &StepUpClaims,
    client_ip: Option<IpAddr>,
    pop_device: Option<&DevicePublicKeyRecord>,
    target: RoleRevokeTarget,
) -> Result<Json<RoleRevokeResponse>, ServerError> {
    let RoleRevokeTarget {
        workspace_id,
        resource_id,
        target_user_id,
        workspace_only,
    } = target;
    let now = state.clock.now();
    let privilege = authorize_workspace_role_manager(
        state,
        actor,
        step_up,
        client_ip,
        pop_device,
        &workspace_id,
        now,
    )
    .await?;

    if workspace_only && resource_id.is_some() {
        return Err(ServerError::BadRequest {
            code: "INVALID_REVOKE_SCOPE",
            message: "workspace_only revocation cannot be combined with resource_id".to_owned(),
        });
    }

    if resource_id
        .as_ref()
        .is_some_and(|res_id| is_workspace_manifest_resource_id(res_id.as_str()))
    {
        return Err(ServerError::BadRequest {
            code: "RESERVED_MANIFEST_RESOURCE_ID",
            message: "resource-scoped roles cannot target the workspace manifest; revoke the workspace-level role instead".to_owned(),
        });
    }

    // ADR-005 §3.2.1: Lock out unsigned workspace-level role revocations once the workspace has
    // a signed authority chain OR when global `VEIL_REQUIRE_SIGNED_ROSTERS=true`.
    if resource_id.is_none()
        && (state.config.require_signed_rosters
            || state
                .policy_store
                .has_workspace_authority(&workspace_id)
                .await?)
    {
        return Err(ServerError::Conflict {
            code: "SIGNED_AUTHORITY_REQUIRED",
            message: "workspace-level membership revocations require a signed WorkspaceAuthorityStatement via POST /v1/workspaces/{workspace_id}/authority".to_owned(),
        });
    }

    // Enforce scoped `KeyRevoke` authorization BEFORE mutating roles so role and envelope
    // revocation never diverge when an ABAC policy denies key revocation.
    if privilege != WorkspaceRoleManagerPrivilege::GlobalAdmin {
        let (revoke_scope, resource_tags) = if let Some(ref res_id) = resource_id {
            let tags = state
                .key_vault
                .find_opaque_resource(&workspace_id, res_id)
                .await?
                .map_or_else(Vec::new, |r| r.classification_tags);
            (
                PolicyScope::Resource {
                    workspace_id: workspace_id.clone(),
                    resource_id: res_id.clone(),
                },
                tags,
            )
        } else {
            (
                PolicyScope::Workspace {
                    workspace_id: workspace_id.clone(),
                },
                Vec::new(),
            )
        };
        let _ = enforce_policy_allow(
            state,
            actor,
            Some(step_up),
            client_ip,
            pop_device,
            PolicyAction::KeyRevoke,
            &revoke_scope,
            resource_tags,
            now,
        )
        .await?;

        // For workspace-wide cascade revocations (`resource_id.is_none() && !workspace_only`),
        // also enforce resource-scoped & tag-gated `KeyRevoke` ABAC policies against EVERY
        // non-manifest resource in the workspace where the target currently holds an active
        // resource-scoped role or active wrapped envelope, failing closed BEFORE any mutation.
        if resource_id.is_none() && !workspace_only {
            let mut affected_resources: std::collections::BTreeSet<ResourceId> =
                std::collections::BTreeSet::new();

            for assignment in state
                .policy_store
                .list_user_role_assignments(&workspace_id, &target_user_id)
                .await?
            {
                if assignment.revoked_at.is_none()
                    && let Some(res_id) = assignment.resource_id
                    && !is_workspace_manifest_resource_id(res_id.as_str())
                {
                    affected_resources.insert(res_id);
                }
            }

            for res_id in state
                .key_vault
                .list_active_envelope_resources_for_user(&workspace_id, &target_user_id)
                .await?
            {
                if !is_workspace_manifest_resource_id(res_id.as_str()) {
                    affected_resources.insert(res_id);
                }
            }

            for res_id in affected_resources {
                let tags = state
                    .key_vault
                    .find_opaque_resource(&workspace_id, &res_id)
                    .await?
                    .map_or_else(Vec::new, |r| r.classification_tags);
                let _ = enforce_policy_allow(
                    state,
                    actor,
                    Some(step_up),
                    client_ip,
                    pop_device,
                    PolicyAction::KeyRevoke,
                    &PolicyScope::Resource {
                        workspace_id: workspace_id.clone(),
                        resource_id: res_id,
                    },
                    tags,
                    now,
                )
                .await?;
            }
        }
    }

    let outcome = state
        .policy_store
        .revoke_role_assignment_atomic_with_envelope_count(AtomicRoleRevocationRequest {
            actor_user_id: actor.user_id.clone(),
            actor_is_global_admin: privilege == WorkspaceRoleManagerPrivilege::GlobalAdmin,
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            target_user_id: target_user_id.clone(),
            workspace_only,
            now,
        })
        .await?;
    let revoked = outcome.revoked;

    // Condition additional envelope revocation strictly on an actual role mutation (`revoked == true`)
    // so no-op role revocations never revoke unrelated wrapped envelopes. Active manifest envelopes
    // for workspace-level revocations were already revoked atomically inside the L1->L2->L5 tx.
    let revoked_envelopes = if revoked {
        let extra = if workspace_only {
            revoke_manifest_envelopes_for_user(state, &target_user_id, &workspace_id, now).await?
        } else {
            state
                .key_vault
                .revoke_user_envelopes_in_scope(
                    &target_user_id,
                    &workspace_id,
                    resource_id.as_ref(),
                    now,
                )
                .await?
        };
        outcome.revoked_manifest_envelopes.saturating_add(extra)
    } else {
        0
    };

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id.clone(),
                "policy_role_revoke",
                "allow",
                if revoked { "REVOKED" } else { "NO_ACTIVE_ROLE" },
                json!({
                    "target_user_id": target_user_id.as_str(),
                    "revoked": revoked,
                    "revoked_envelopes": revoked_envelopes,
                    "workspace_only": workspace_only,
                }),
            )
            .with_device(pop_device.map(|d| d.device_id.clone()))
            .with_workspace(Some(workspace_id.clone()))
            .with_resource(resource_id.clone()),
        )
        .await?;

    Ok(Json(RoleRevokeResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.map(|id| id.as_str().to_owned()),
        user_id: target_user_id.as_str().to_owned(),
        revoked,
        revoked_envelopes,
    }))
}

async fn create_abac_rule_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<AbacRuleInput>,
) -> Result<impl IntoResponse, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();
    let rule = build_abac_rule(&workspace_id, &actor.user_id, now, payload)?;
    let persisted = state.policy_store.create_abac_rule(rule).await?;

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_rule_create",
                "allow",
                "CREATED",
                json!({
                    "rule_id": persisted.rule_id,
                    "effect": persisted.effect.as_db_str(),
                    "priority": persisted.priority,
                    "enabled": persisted.enabled,
                }),
            )
            .with_workspace(Some(workspace_id))
            .with_resource(persisted.resource_id.clone()),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(AbacRuleResponse::from(&persisted)),
    ))
}

async fn list_abac_rules_handler(
    State(state): State<AppState>,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<IncludeAllQuery>,
) -> Result<Json<AbacRulesListResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let rules = state
        .policy_store
        .list_abac_rules(&workspace_id, query.include_disabled)
        .await?;
    Ok(Json(AbacRulesListResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        rules: rules.iter().map(AbacRuleResponse::from).collect(),
    }))
}

async fn update_abac_rule_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path((raw_workspace_id, rule_id)): Path<(String, Uuid)>,
    Json(mut payload): Json<AbacRuleInput>,
) -> Result<Json<AbacRuleResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    payload.rule_id = Some(rule_id);
    let now = state.clock.now();
    let rule = build_abac_rule(&workspace_id, &actor.user_id, now, payload)?;
    let persisted = state.policy_store.update_abac_rule(rule).await?;

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_rule_update",
                "allow",
                "UPDATED",
                json!({
                    "rule_id": persisted.rule_id,
                    "effect": persisted.effect.as_db_str(),
                    "priority": persisted.priority,
                    "enabled": persisted.enabled,
                }),
            )
            .with_workspace(Some(workspace_id))
            .with_resource(persisted.resource_id.clone()),
        )
        .await?;

    Ok(Json(AbacRuleResponse::from(&persisted)))
}

async fn delete_abac_rule_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path((raw_workspace_id, rule_id)): Path<(String, Uuid)>,
) -> Result<Json<AbacRuleDeleteResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let existing = state
        .policy_store
        .find_abac_rule(&workspace_id, rule_id)
        .await?
        .ok_or_else(|| ServerError::NotFound("ABAC rule not found".to_owned()))?;
    let deleted = state
        .policy_store
        .delete_abac_rule(&workspace_id, rule_id)
        .await?;

    let now = state.clock.now();
    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_rule_delete",
                "allow",
                "DELETED",
                json!({
                    "rule_id": rule_id,
                    "deleted": deleted,
                }),
            )
            .with_workspace(Some(workspace_id.clone()))
            .with_resource(existing.resource_id),
        )
        .await?;

    Ok(Json(AbacRuleDeleteResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        rule_id,
        deleted,
    }))
}

fn build_abac_rule(
    workspace_id: &WorkspaceId,
    actor_user_id: &UserId,
    now: DateTime<Utc>,
    input: AbacRuleInput,
) -> Result<AbacRule, ServerError> {
    let resource_id = input.resource_id.map(ResourceId::new).transpose()?;
    let rule = AbacRule {
        rule_id: input.rule_id.unwrap_or_else(Uuid::new_v4),
        workspace_id: workspace_id.clone(),
        resource_id,
        effect: input.effect,
        priority: input.priority,
        condition: input.condition,
        capabilities: input.capabilities,
        enabled: input.enabled,
        created_by: actor_user_id.clone(),
        created_at: now,
        updated_at: now,
    };
    rule.validate()?;
    Ok(rule)
}

// ---------------------------------------------------------------------------
// Policy-Enforced Key Distribution, Ephemeral Exchange & Capability Signing
// (Stories #19 & #22)
// ---------------------------------------------------------------------------

#[allow(clippy::unused_async)] // Axum route handlers must be async
async fn capability_public_key_handler(
    State(state): State<AppState>,
) -> Json<CapabilityPublicKeyResponse> {
    Json(state.capability_signer.public_key_info())
}

const fn policy_action_name(action: PolicyAction) -> &'static str {
    match action {
        PolicyAction::WorkspaceRead => "workspace_read",
        PolicyAction::WorkspaceManage => "workspace_manage",
        PolicyAction::KeyWrapCreate => "key_wrap_create",
        PolicyAction::KeyUnwrapRead => "key_unwrap_read",
        PolicyAction::KeyUnwrapEdit => "key_unwrap_edit",
        PolicyAction::KeyShare => "key_share",
        PolicyAction::KeyRotate => "key_rotate",
        PolicyAction::KeyRevoke => "key_revoke",
    }
}

fn decode_b64_fixed<const N: usize>(
    encoded: &str,
    field: &'static str,
) -> Result<[u8; N], ServerError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: format!("{field} must not be empty"),
        });
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: format!("{field} is not valid standard Base64"),
        })?;
    decoded.try_into().map_err(|_| ServerError::BadRequest {
        code: "INVALID_WRAPPED_ENVELOPE",
        message: format!("{field} must decode to exactly {N} bytes"),
    })
}

fn decode_b64_vec(encoded: &str, field: &'static str) -> Result<Vec<u8>, ServerError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: format!("{field} must not be empty"),
        });
    }
    BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: format!("{field} is not valid standard Base64"),
        })
}

fn parse_wrapped_envelope_input(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    input: WrappedEnvelopeInput,
    now: DateTime<Utc>,
) -> Result<WrappedKeyEnvelopeRecord, ServerError> {
    let recipient_user_id = UserId::new(input.recipient_user_id)?;
    let recipient_device_id = DeviceId::new(input.recipient_device_id)?;
    let wrap_algorithm = parse_wrap_algorithm_input(&input.wrap_algorithm)?;
    let payload_cipher_suite = parse_cipher_suite_input(&input.payload_cipher_suite)?;
    let ephemeral_public_key = decode_and_validate_x25519_b64(&input.ephemeral_public_key_b64)?;
    let kem_ciphertext = input
        .kem_ciphertext_b64
        .as_deref()
        .map(decode_and_validate_kem_ciphertext_b64)
        .transpose()?;
    let nonce = decode_b64_fixed::<WRAP_NONCE_LEN>(&input.nonce_b64, "nonce_b64")?;
    let wrapped_key_ciphertext = decode_b64_vec(
        &input.wrapped_key_ciphertext_b64,
        "wrapped_key_ciphertext_b64",
    )?;
    let integrity_tag =
        decode_b64_fixed::<WRAP_TAG_LEN>(&input.integrity_tag_b64, "integrity_tag_b64")?;
    let aad_context = decode_b64_vec(&input.aad_context_b64, "aad_context_b64")?;

    let record = WrappedKeyEnvelopeRecord {
        envelope_id: input.envelope_id.unwrap_or_else(Uuid::new_v4),
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
        recipient_user_id,
        recipient_device_id,
        key_version: input.key_version,
        wrap_algorithm,
        payload_cipher_suite,
        ephemeral_public_key,
        kem_ciphertext,
        nonce,
        wrapped_key_ciphertext,
        integrity_tag,
        aad_context,
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    validate_wrapped_envelope(&record)?;
    Ok(record)
}

fn parse_workspace_wrapped_dek_input(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    input: WorkspaceWrappedDekInput,
    now: DateTime<Utc>,
) -> Result<WorkspaceWrappedDekRecord, ServerError> {
    let wrap_algorithm = parse_symmetric_wrap_algorithm_input(&input.wrap_algorithm)?;
    let payload_cipher_suite = parse_cipher_suite_input(&input.payload_cipher_suite)?;
    let nonce = decode_b64_fixed::<WRAP_NONCE_LEN>(&input.nonce_b64, "nonce_b64")?;
    let wrapped_dek_ciphertext = decode_b64_vec(
        &input.wrapped_dek_ciphertext_b64,
        "wrapped_dek_ciphertext_b64",
    )?;
    let integrity_tag =
        decode_b64_fixed::<WRAP_TAG_LEN>(&input.integrity_tag_b64, "integrity_tag_b64")?;
    let aad_context = decode_b64_vec(&input.aad_context_b64, "aad_context_b64")?;

    let record = WorkspaceWrappedDekRecord {
        wrapped_dek_id: input.wrapped_dek_id.unwrap_or_else(Uuid::new_v4),
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
        key_version: input.key_version,
        wk_version: input.wk_version,
        wrap_algorithm,
        payload_cipher_suite,
        nonce,
        wrapped_dek_ciphertext,
        integrity_tag,
        aad_context,
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    validate_workspace_wrapped_dek(&record)?;
    Ok(record)
}

async fn verify_recipient_accounts_active(
    state: &AppState,
    envelopes: &[WrappedKeyEnvelopeRecord],
) -> Result<(), ServerError> {
    let mut checked = std::collections::HashSet::new();
    for env in envelopes {
        if !checked.insert(env.recipient_user_id.as_str().to_owned()) {
            continue;
        }
        let account = state
            .store
            .find_account_by_id(&env.recipient_user_id)
            .await?
            .ok_or_else(|| ServerError::NotFound("recipient user account not found".to_owned()))?;
        if account.status != AccountStatus::Active {
            return Err(ServerError::Conflict {
                code: "RECIPIENT_ACCOUNT_INACTIVE",
                message: "cannot publish wrapped key envelope for an inactive recipient account"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

/// Verifies that `device_id` exists, belongs to `claims.user_id`, has
/// `DeviceKeyStatus::Active`, and matches any `DPoP`-verified caller device
/// (`403 DPOP_DEVICE_MISMATCH` on mismatch). Any failure is recorded in the
/// tamper-evident `AuditStore` and fails closed.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn verify_caller_active_device(
    state: &AppState,
    claims: &SessionClaims,
    device_id: &DeviceId,
    verified_pop: Option<&VerifiedDevicePop>,
    workspace_id: Option<&WorkspaceId>,
    resource_id: Option<&ResourceId>,
    action_name: &'static str,
    client_ip: Option<IpAddr>,
    now: DateTime<Utc>,
) -> Result<DevicePublicKeyRecord, ServerError> {
    if let Some(pop) = verified_pop {
        if pop.device.device_id != *device_id {
            append_denied_audit_event(
                state,
                NewAuditEvent::new(
                    now,
                    claims.user_id.clone(),
                    action_name,
                    "deny",
                    "DPOP_DEVICE_MISMATCH",
                    json!({
                        "claimed_device_id": device_id.as_str(),
                        "dpop_device_id": pop.device.device_id.as_str(),
                        "client_ip": client_ip.map(|ip| ip.to_string()),
                    }),
                )
                .with_device(Some(pop.device.device_id.clone()))
                .with_workspace(workspace_id.cloned())
                .with_resource(resource_id.cloned()),
            )
            .await?;
            return Err(ServerError::DpopDeviceMismatch);
        }
        return Ok(pop.device.clone());
    }

    let Some(device) = state.key_vault.find_device_key(device_id).await? else {
        append_denied_audit_event(
            state,
            NewAuditEvent::new(
                now,
                claims.user_id.clone(),
                action_name,
                "deny",
                "DEVICE_NOT_REGISTERED",
                json!({
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(device_id.clone()))
            .with_workspace(workspace_id.cloned())
            .with_resource(resource_id.cloned()),
        )
        .await?;
        // Return an identical client-facing 403 code & message for missing vs foreign
        // device_id so non-admin callers cannot probe foreign device_id existence.
        return Err(ServerError::PolicyDenied {
            code: "DEVICE_ACCESS_DENIED",
            message: "target device is not registered to the authenticated user".to_owned(),
        });
    };

    if device.user_id != claims.user_id {
        append_denied_audit_event(
            state,
            NewAuditEvent::new(
                now,
                claims.user_id.clone(),
                action_name,
                "deny",
                "DEVICE_OWNERSHIP_MISMATCH",
                json!({
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(device_id.clone()))
            .with_workspace(workspace_id.cloned())
            .with_resource(resource_id.cloned()),
        )
        .await?;
        return Err(ServerError::PolicyDenied {
            code: "DEVICE_ACCESS_DENIED",
            message: "target device is not registered to the authenticated user".to_owned(),
        });
    }

    if device.status != DeviceKeyStatus::Active {
        append_denied_audit_event(
            state,
            NewAuditEvent::new(
                now,
                claims.user_id.clone(),
                action_name,
                "deny",
                "DEVICE_REVOKED",
                json!({
                    "device_posture": device.trust_posture.as_db_str(),
                    "device_hardware_isolation": device.hardware_isolation_posture.as_db_str(),
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(device_id.clone()))
            .with_workspace(workspace_id.cloned())
            .with_resource(resource_id.cloned()),
        )
        .await?;
        return Err(ServerError::PolicyDenied {
            code: "DEVICE_REVOKED",
            message: "target device key has been revoked".to_owned(),
        });
    }

    // Defense-in-depth Phase 2 ratchet check: a device with an enrolled Ed25519 DPoP key
    // can never be claimed without verified `X-Veil-DPoP`.
    if device.public_key_ed25519.is_some() {
        return Err(ServerError::DpopProofMissing);
    }

    Ok(device)
}

struct LoadedPolicyInputs {
    principal: PolicyPrincipal,
    context: EvaluationContext,
    role_assignments: Vec<WorkspaceRoleAssignment>,
    abac_rules: Vec<AbacRule>,
}

#[allow(clippy::too_many_arguments)]
async fn load_request_policy_inputs(
    state: &AppState,
    claims: &SessionClaims,
    step_up: Option<&StepUpClaims>,
    client_ip: Option<IpAddr>,
    device: Option<&DevicePublicKeyRecord>,
    scope: &PolicyScope,
    resource_tags: Vec<String>,
    now: DateTime<Utc>,
) -> Result<LoadedPolicyInputs, ServerError> {
    let account = state
        .store
        .find_account_by_id(&claims.user_id)
        .await?
        .ok_or(ServerError::SessionInvalid)?;

    let principal = PolicyPrincipal {
        user_id: claims.user_id.clone(),
        account_role: account.role,
        account_status: account.status,
    };
    let context = EvaluationContext {
        now,
        client_ip,
        device_id: device.map(|d| d.device_id.clone()),
        device_status: device.map(|d| d.status),
        device_posture: device.map(|d| d.trust_posture),
        device_hardware_isolation: device.map(|d| d.hardware_isolation_posture),
        mfa_verified_at: step_up.map(|s| s.verified_at).or(claims.totp_verified_at),
        resource_tags,
    };

    let role_assignments = state
        .policy_store
        .list_user_role_assignments(scope.workspace_id(), &claims.user_id)
        .await?;
    let abac_rules = state
        .policy_store
        .list_abac_rules(scope.workspace_id(), false)
        .await?;

    Ok(LoadedPolicyInputs {
        principal,
        context,
        role_assignments,
        abac_rules,
    })
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_request_policy(
    state: &AppState,
    claims: &SessionClaims,
    step_up: Option<&StepUpClaims>,
    client_ip: Option<IpAddr>,
    device: Option<&DevicePublicKeyRecord>,
    action: PolicyAction,
    scope: &PolicyScope,
    resource_tags: Vec<String>,
    now: DateTime<Utc>,
) -> Result<PolicyDecision, ServerError> {
    let inputs = load_request_policy_inputs(
        state,
        claims,
        step_up,
        client_ip,
        device,
        scope,
        resource_tags,
        now,
    )
    .await?;

    Ok(evaluate_policy(
        &inputs.principal,
        &inputs.context,
        action,
        scope,
        &inputs.role_assignments,
        &inputs.abac_rules,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn audit_policy_denial(
    state: &AppState,
    claims: &SessionClaims,
    device: Option<&DevicePublicKeyRecord>,
    scope: &PolicyScope,
    action: PolicyAction,
    reason: &'static str,
    matched_rule_ids: &[Uuid],
    client_ip: Option<IpAddr>,
    now: DateTime<Utc>,
) -> Result<ServerError, ServerError> {
    let action_name = policy_action_name(action);
    append_denied_audit_event(
        state,
        NewAuditEvent::new(
            now,
            claims.user_id.clone(),
            action_name,
            "deny",
            reason,
            json!({
                "matched_rule_ids": matched_rule_ids,
                "device_posture": device.map(|d| d.trust_posture.as_db_str()),
                "device_hardware_isolation": device.map(|d| d.hardware_isolation_posture.as_db_str()),
                "client_ip": client_ip.map(|ip| ip.to_string()),
            }),
        )
        .with_device(device.map(|d| d.device_id.clone()))
        .with_workspace(Some(scope.workspace_id().clone()))
        .with_resource(scope.resource_id().cloned()),
    )
    .await?;

    Ok(ServerError::PolicyDenied {
        code: reason,
        message: format!("policy denied {action_name}: {reason}"),
    })
}

struct EnvelopeRetrievalParams {
    workspace_id: WorkspaceId,
    resource_id: ResourceId,
    device_id: DeviceId,
    /// Optional `(exchange_session_id, retrieval_nonce)` pair supplied strictly
    /// via `POST /v1/keys/envelopes/retrieve` JSON body (never URL query strings).
    ephemeral_exchange: Option<(Uuid, String)>,
    requested_access_mode: Option<AccessMode>,
}

/// Core 7-step policy-enforced key envelope retrieval flow shared by
/// `GET /v1/keys/envelopes/{resource_id}` and `POST /v1/keys/envelopes/retrieve`
/// (Stories #19 & #22).
///
/// Strict execution order:
/// 1. Authenticated session + fresh TOTP step-up (enforced by Axum middleware).
/// 2. Verify target `device_id` belongs to authenticated user & is `Active`.
/// 3. Build `EvaluationContext` from identity, device posture, IP, `Clock`,
///    MFA freshness, and opaque resource classification tags.
/// 4. Evaluate deterministic RBAC/ABAC policy engine BEFORE touching `wrapped_key_envelopes`.
/// 5. Record EVERY allow/deny decision in tamper-evident `AuditStore` (zero secrets).
/// 6. On `Deny`, return `403 Forbidden` with structured reason code & zero envelope data.
/// 7. On `Allow`, fetch active wrapped envelopes for that active device and sign
///    a canonical Ed25519 [`SignedCapabilityClaim`] bound to the retrieval nonce.
#[allow(clippy::too_many_lines)]
async fn execute_envelope_retrieval(
    state: &AppState,
    claims: &SessionClaims,
    step_up: &StepUpClaims,
    verified_pop: Option<&VerifiedDevicePop>,
    client_ip: Option<IpAddr>,
    params: EnvelopeRetrievalParams,
) -> Result<Json<KeyEnvelopeAccessResponse>, ServerError> {
    let now = state.clock.now();
    let action = match params.requested_access_mode {
        Some(AccessMode::Editable) => PolicyAction::KeyUnwrapEdit,
        Some(AccessMode::ViewOnly) | None => PolicyAction::KeyUnwrapRead,
    };
    let action_name = policy_action_name(action);
    let is_manifest = is_workspace_manifest_resource_id(params.resource_id.as_str());
    let scope = manifest_or_resource_scope(&params.workspace_id, &params.resource_id, is_manifest);

    // Step 2: Verify target device belongs to authenticated user, is Active, and matches DPoP.
    let device = verify_caller_active_device(
        state,
        claims,
        &params.device_id,
        verified_pop,
        Some(&params.workspace_id),
        Some(&params.resource_id),
        action_name,
        client_ip,
        now,
    )
    .await?;

    // Step 3: Load opaque resource metadata (classification tags only; NEVER wrapped envelopes yet).
    let maybe_resource = state
        .key_vault
        .find_opaque_resource(&params.workspace_id, &params.resource_id)
        .await?;
    let resource_tags = maybe_resource
        .as_ref()
        .map_or_else(Vec::new, |r| r.classification_tags.clone());

    // Step 4: Invoke deterministic RBAC/ABAC policy engine BEFORE querying wrapped_key_envelopes.
    let decision = evaluate_request_policy(
        state,
        claims,
        Some(step_up),
        client_ip,
        Some(&device),
        action,
        &scope,
        resource_tags,
        now,
    )
    .await?;

    let (mut capabilities, matched_rule_ids) = match decision {
        PolicyDecision::Deny {
            reason,
            matched_rule_ids,
        } => {
            // Steps 5 & 6: Audit deny decision and fail closed with 403 and zero envelope data.
            return Err(audit_policy_denial(
                state,
                claims,
                Some(&device),
                &scope,
                action,
                reason,
                &matched_rule_ids,
                client_ip,
                now,
            )
            .await?);
        }
        PolicyDecision::Allow {
            capabilities,
            matched_rule_ids,
        } => (capabilities, matched_rule_ids),
    };

    // Option A (#160.1): Read-authorized opens (`access_mode` omitted or `view_only`) MUST
    // never yield an `editable` capability claim, audit record, or rotation recipient list
    // unless `access_mode = editable` was explicitly requested AND passed `KeyUnwrapEdit`
    // under the exact same policy context.
    if params.requested_access_mode != Some(AccessMode::Editable) {
        capabilities.access_mode = AccessMode::ViewOnly;
    }

    // Validate & atomically consume ephemeral retrieval session if supplied (anti-replay).
    let (exchange_session_id_for_audit, retrieval_nonce) = if let Some((
        exchange_session_id,
        expected_nonce,
    )) = params.ephemeral_exchange
    {
        match state
            .exchange_sessions
            .consume_session(&ExchangeSessionBinding {
                exchange_session_id,
                expected_nonce: &expected_nonce,
                user_id: &claims.user_id,
                session_id: claims.session_id,
                device_id: &params.device_id,
                workspace_id: &params.workspace_id,
                resource_id: &params.resource_id,
                now,
            })
            .await?
        {
            Ok(nonce) => (Some(exchange_session_id), nonce),
            Err(code) => {
                append_denied_audit_event(
                    state,
                    NewAuditEvent::new(
                        now,
                        claims.user_id.clone(),
                        action_name,
                        "deny",
                        code,
                        json!({
                            "exchange_session_id": exchange_session_id,
                            "device_posture": device.trust_posture.as_db_str(),
                            "device_hardware_isolation": device.hardware_isolation_posture.as_db_str(),
                            "client_ip": client_ip.map(|ip| ip.to_string()),
                        }),
                    )
                    .with_device(Some(params.device_id.clone()))
                    .with_workspace(Some(params.workspace_id.clone()))
                    .with_resource(Some(params.resource_id.clone())),
                )
                .await?;
                return Err(ServerError::PolicyDenied {
                    code,
                    message: format!("ephemeral key exchange session rejected: {code}"),
                });
            }
        }
    } else {
        (None, generate_opaque_token().expose_secret().to_owned())
    };

    let Some(resource) = maybe_resource else {
        append_denied_audit_event(
            state,
            NewAuditEvent::new(
                now,
                claims.user_id.clone(),
                action_name,
                "deny",
                "RESOURCE_NOT_FOUND",
                json!({
                    "matched_rule_ids": matched_rule_ids,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(params.device_id.clone()))
            .with_workspace(Some(params.workspace_id.clone()))
            .with_resource(Some(params.resource_id.clone())),
        )
        .await?;
        return Err(ServerError::NotFound(
            "opaque resource not found".to_owned(),
        ));
    };

    if state.config.require_blob_commitments && !resource.is_blob_committed() {
        append_denied_audit_event(
            state,
            NewAuditEvent::new(
                now,
                claims.user_id.clone(),
                action_name,
                "deny",
                "BLOB_COMMITMENT_REQUIRED",
                json!({
                    "matched_rule_ids": matched_rule_ids,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(params.device_id.clone()))
            .with_workspace(Some(params.workspace_id.clone()))
            .with_resource(Some(params.resource_id.clone())),
        )
        .await?;
        return Err(ServerError::Conflict {
            code: "BLOB_COMMITMENT_REQUIRED",
            message: "VEIL_REQUIRE_BLOB_COMMITMENTS=true rejects key envelope retrieval for uncommitted legacy resources; backfill a BlobFreshnessCommitment first".to_owned(),
        });
    }

    let claim_id = Uuid::new_v4();

    // Step 7 (part A, strictly AFTER PolicyDecision::Allow): Fetch recipient's active per-device
    // wrapped envelopes strictly for the current key epoch, optional team-pool
    // `workspace_wrapped_dek`, and workspace `current_wk_version`.
    let envelopes: Vec<WrappedKeyEnvelopeResponse> = state
        .key_vault
        .list_active_envelopes_for_device_version(
            &params.workspace_id,
            &params.resource_id,
            &claims.user_id,
            &params.device_id,
            resource.current_key_version,
        )
        .await?
        .iter()
        .map(WrappedKeyEnvelopeResponse::from)
        .collect();

    let has_workspace_role =
        user_has_active_workspace_role(state, &params.workspace_id, &claims.user_id).await?;

    let workspace_wrapped_dek_record = if is_manifest {
        None
    } else {
        state
            .key_vault
            .find_active_workspace_wrapped_dek(
                &params.workspace_id,
                &params.resource_id,
                Some(resource.current_key_version),
            )
            .await?
    };
    if workspace_wrapped_dek_record.is_some() && !has_workspace_role {
        return Err(audit_policy_denial(
            state,
            claims,
            Some(&device),
            &scope,
            action,
            "WORKSPACE_MEMBERSHIP_REQUIRED",
            &matched_rule_ids,
            client_ip,
            now,
        )
        .await?);
    }
    let (current_wk_version, wkek_epoch_status, wkek_stale_reason, wkek_stale_since) =
        if is_manifest && has_workspace_role {
            (
                Some(resource.current_key_version),
                Some(resource.wkek_epoch_status),
                resource.wkek_stale_reason.clone(),
                resource.wkek_stale_since,
            )
        } else if !is_manifest && has_workspace_role {
            match state
                .key_vault
                .find_workspace_wkek_epoch_state(&params.workspace_id)
                .await?
            {
                Some(epoch) => (
                    Some(epoch.wk_version),
                    Some(epoch.status),
                    epoch.stale_reason,
                    epoch.stale_since,
                ),
                None => (None, None, None, None),
            }
        } else {
            (None, None, None, None)
        };

    let key_mode = if workspace_wrapped_dek_record.is_some() {
        "workspace_wrapped_dek"
    } else {
        "device_envelopes"
    };
    let wrapped_dek_wk_version = workspace_wrapped_dek_record.as_ref().map(|w| w.wk_version);

    // Step 5 (Allow): Record allow decision in tamper-evident AuditStore BEFORE releasing key material.
    // Never log key ciphertext, nonces, tags, or capability signatures.
    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id.clone(),
                action_name,
                "allow",
                "POLICY_ALLOW",
                json!({
                    "claim_id": claim_id,
                    "key_version": resource.current_key_version,
                    "key_mode": key_mode,
                    "wk_version": wrapped_dek_wk_version,
                    "current_wk_version": current_wk_version,
                    "wkek_epoch_status": wkek_epoch_status.map(WkekEpochStatus::as_db_str),
                    "access_mode": capabilities.access_mode,
                    "watermark_required": capabilities.watermark_required,
                    "watermark_label": capabilities.watermark_label,
                    "matched_rule_ids": matched_rule_ids,
                    "exchange_session_id": exchange_session_id_for_audit,
                    "device_posture": device.trust_posture.as_db_str(),
                    "device_hardware_isolation": device.hardware_isolation_posture.as_db_str(),
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(params.device_id.clone()))
            .with_workspace(Some(params.workspace_id.clone()))
            .with_resource(Some(params.resource_id.clone())),
        )
        .await?;

    let workspace_wrapped_dek = workspace_wrapped_dek_record
        .as_ref()
        .map(WorkspaceWrappedDekResponse::from);

    // When the caller holds Editable + KeyRotate authorization on a per-device wrapped resource
    // (restricted doc or workspace manifest), include the distinct opaque user IDs holding active,
    // non-revoked envelopes at `current_key_version` so key rotation preserves all existing
    // authorized collaborators without exposing any other user's ciphertext envelopes or keys.
    // On workspace manifest retrievals (both Editable and ViewOnly/ReadOnly), also compute the
    // non-secret `all_active_envelopes_pq_hybrid` posture flag: `true` iff at least one active
    // PQ-hybrid WKEK envelope exists and zero active or revoked classical envelopes exist at
    // `current_key_version` (preventing HNDL-tainted WKEKs from appearing PQ-clean).
    let (active_recipient_user_ids, all_active_envelopes_pq_hybrid) =
        if workspace_wrapped_dek.is_none() {
            let can_rotate = if capabilities.access_mode == AccessMode::Editable {
                matches!(
                    evaluate_request_policy(
                        state,
                        claims,
                        Some(step_up),
                        client_ip,
                        Some(&device),
                        PolicyAction::KeyRotate,
                        &scope,
                        resource.classification_tags.clone(),
                        now,
                    )
                    .await?,
                    PolicyDecision::Allow { .. }
                )
            } else {
                false
            };
            let all_active_envelopes_pq_hybrid = if is_manifest {
                Some(
                    state
                        .key_vault
                        .summarize_envelope_epoch_posture(
                            &params.workspace_id,
                            &params.resource_id,
                            resource.current_key_version,
                        )
                        .await?
                        .all_active_envelopes_pq_hybrid(),
                )
            } else {
                None
            };
            let active_recipient_user_ids = if can_rotate {
                state
                    .key_vault
                    .list_active_epoch_recipient_user_ids(
                        &params.workspace_id,
                        &params.resource_id,
                        resource.current_key_version,
                    )
                    .await?
                    .into_iter()
                    .map(|uid| uid.as_str().to_owned())
                    .collect()
            } else {
                Vec::new()
            };
            (active_recipient_user_ids, all_active_envelopes_pq_hybrid)
        } else {
            (Vec::new(), None)
        };

    // ADR-005 §3.5.1 Pre-ADR-005 Legacy Row Emission Invariant:
    // Whenever `current_blob_sha256 IS NULL`, emit BOTH `current_blob_sha256_hex = None` AND
    // `current_revision = None` (NEVER the uninitialized Migration `0013` default `Some(1)`!).
    let (claim_blob_sha256_hex, claim_revision) = resource.capability_freshness_fields();
    let blob_comm_wire =
        OptionalBlobCommitmentWireFields::from_record(resource.blob_commitment()?.as_ref());

    let capability_claim = state.capability_signer.issue_signed_claim(
        CapabilityClaimInput {
            claim_id,
            user_id: claims.user_id.clone(),
            device_id: params.device_id.clone(),
            workspace_id: params.workspace_id.clone(),
            resource_id: params.resource_id.clone(),
            key_version: resource.current_key_version,
            retrieval_nonce: Some(retrieval_nonce),
            current_blob_id: Some(resource.current_blob_id.as_str().to_owned()),
            current_blob_sha256_hex: claim_blob_sha256_hex,
            current_revision: claim_revision,
        },
        &capabilities,
        now,
        state.config.capability_claim_ttl_secs,
    )?;

    let wkek_commitment = if is_manifest
        && user_has_active_workspace_role(state, &params.workspace_id, &claims.user_id).await?
    {
        state
            .key_vault
            .find_wkek_epoch_commitment(&params.workspace_id, Some(resource.current_key_version))
            .await?
            .as_ref()
            .map(WkekEpochCommitmentDto::from_record)
            .transpose()?
    } else {
        None
    };

    Ok(Json(KeyEnvelopeAccessResponse {
        workspace_id: params.workspace_id.as_str().to_owned(),
        resource_id: params.resource_id.as_str().to_owned(),
        current_blob_id: resource.current_blob_id.as_str().to_owned(),
        current_key_version: resource.current_key_version,
        user_id: claims.user_id.as_str().to_owned(),
        device_id: params.device_id.as_str().to_owned(),
        totp_verified: claims.totp_verified,
        totp_verified_at: step_up.verified_at,
        envelopes,
        workspace_wrapped_dek,
        current_wk_version,
        wkek_epoch_status,
        wkek_stale_reason,
        wkek_stale_since,
        capability_claim,
        active_recipient_user_ids,
        all_active_envelopes_pq_hybrid,
        wkek_commitment,
        current_blob_sha256_hex: blob_comm_wire.current_blob_sha256_hex,
        prev_blob_sha256_hex: blob_comm_wire.prev_blob_sha256_hex,
        current_revision: blob_comm_wire.current_revision,
        commitment_signature_algorithm: blob_comm_wire.commitment_signature_algorithm,
        commitment_authority_seq: blob_comm_wire.commitment_authority_seq,
        commitment_signer_user_id: blob_comm_wire.commitment_signer_user_id,
        commitment_signer_root_generation: blob_comm_wire.commitment_signer_root_generation,
        commitment_signer_roster_seq: blob_comm_wire.commitment_signer_roster_seq,
        commitment_signer_device_id: blob_comm_wire.commitment_signer_device_id,
        commitment_signature_b64: blob_comm_wire.commitment_signature_b64,
        commitment_pq_signature_b64: blob_comm_wire.commitment_pq_signature_b64,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_required_caller_device(
    state: &AppState,
    claims: &SessionClaims,
    raw_device_id: String,
    verified_pop: Option<&VerifiedDevicePop>,
    workspace_id: Option<&WorkspaceId>,
    resource_id: Option<&ResourceId>,
    action_name: &'static str,
    client_ip: Option<IpAddr>,
    now: DateTime<Utc>,
) -> Result<DevicePublicKeyRecord, ServerError> {
    let dev_id = DeviceId::new(raw_device_id)?;
    verify_caller_active_device(
        state,
        claims,
        &dev_id,
        verified_pop,
        workspace_id,
        resource_id,
        action_name,
        client_ip,
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn enforce_policy_allow(
    state: &AppState,
    claims: &SessionClaims,
    step_up: Option<&StepUpClaims>,
    client_ip: Option<IpAddr>,
    device: Option<&DevicePublicKeyRecord>,
    action: PolicyAction,
    scope: &PolicyScope,
    resource_tags: Vec<String>,
    now: DateTime<Utc>,
) -> Result<(CapabilityConstraints, Vec<Uuid>), ServerError> {
    let decision = evaluate_request_policy(
        state,
        claims,
        step_up,
        client_ip,
        device,
        action,
        scope,
        resource_tags,
        now,
    )
    .await?;
    match decision {
        PolicyDecision::Deny {
            reason,
            matched_rule_ids,
        } => Err(audit_policy_denial(
            state,
            claims,
            device,
            scope,
            action,
            reason,
            &matched_rule_ids,
            client_ip,
            now,
        )
        .await?),
        PolicyDecision::Allow {
            capabilities,
            matched_rule_ids,
        } => Ok((capabilities, matched_rule_ids)),
    }
}

async fn create_exchange_session_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<CreateExchangeSessionRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let workspace_id = WorkspaceId::new(payload.workspace_id)?;
    let resource_id = ResourceId::new(payload.resource_id)?;
    let device_id = DeviceId::new(payload.device_id)?;
    if let Some(ephemeral_pk) = payload.client_ephemeral_public_key_b64.as_deref() {
        let _ = decode_and_validate_x25519_b64(ephemeral_pk)?;
    }

    let now = state.clock.now();
    let action = match payload.access_mode {
        Some(AccessMode::Editable) => PolicyAction::KeyUnwrapEdit,
        Some(AccessMode::ViewOnly) | None => PolicyAction::KeyUnwrapRead,
    };
    let scope = manifest_or_resource_scope(
        &workspace_id,
        &resource_id,
        is_workspace_manifest_resource_id(resource_id.as_str()),
    );

    let device = verify_caller_active_device(
        &state,
        &claims,
        &device_id,
        pop_ref,
        Some(&workspace_id),
        Some(&resource_id),
        "key_exchange_session",
        client_ip,
        now,
    )
    .await?;

    let resource_tags = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?
        .map_or_else(Vec::new, |r| r.classification_tags);

    let _ = enforce_policy_allow(
        &state,
        &claims,
        Some(&step_up),
        client_ip,
        Some(&device),
        action,
        &scope,
        resource_tags,
        now,
    )
    .await?;

    let session = state
        .exchange_sessions
        .create_session(
            claims.user_id.clone(),
            claims.session_id,
            device_id.clone(),
            workspace_id.clone(),
            resource_id.clone(),
            now,
            state.config.exchange_session_ttl_secs,
        )
        .await?;

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "key_exchange_session",
                "allow",
                "SESSION_CREATED",
                json!({
                    "exchange_session_id": session.exchange_session_id,
                    "device_posture": device.trust_posture.as_db_str(),
                    "device_hardware_isolation": device.hardware_isolation_posture.as_db_str(),
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(device_id.clone()))
            .with_workspace(Some(workspace_id.clone()))
            .with_resource(Some(resource_id.clone())),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateExchangeSessionResponse {
            exchange_session_id: session.exchange_session_id,
            retrieval_nonce: session.retrieval_nonce,
            workspace_id: workspace_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            device_id: device_id.as_str().to_owned(),
            issued_at: session.issued_at,
            expires_at: session.expires_at,
        }),
    ))
}

async fn get_key_envelopes_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_resource_id): Path<String>,
    Query(query): Query<RetrieveEnvelopesQuery>,
) -> Result<Json<KeyEnvelopeAccessResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let resource_id = ResourceId::new(raw_resource_id)?;
    let workspace_id = WorkspaceId::new(query.workspace_id)?;
    let device_id = DeviceId::new(query.device_id)?;

    execute_envelope_retrieval(
        &state,
        &claims,
        &step_up,
        pop_ref,
        client_ip,
        EnvelopeRetrievalParams {
            workspace_id,
            resource_id,
            device_id,
            ephemeral_exchange: None,
            requested_access_mode: query.access_mode,
        },
    )
    .await
}

async fn retrieve_key_envelopes_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<RetrieveEnvelopesRequest>,
) -> Result<Json<KeyEnvelopeAccessResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let workspace_id = WorkspaceId::new(payload.workspace_id)?;
    let resource_id = ResourceId::new(payload.resource_id)?;
    let device_id = DeviceId::new(payload.device_id)?;
    if payload.retrieval_nonce.trim().is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_RETRIEVAL_NONCE",
            message: "retrieval_nonce must not be empty".to_owned(),
        });
    }

    execute_envelope_retrieval(
        &state,
        &claims,
        &step_up,
        pop_ref,
        client_ip,
        EnvelopeRetrievalParams {
            workspace_id,
            resource_id,
            device_id,
            ephemeral_exchange: Some((payload.exchange_session_id, payload.retrieval_nonce)),
            requested_access_mode: payload.access_mode,
        },
    )
    .await
}

fn parse_blob_id(raw: String, field: &str) -> Result<BlobId, ServerError> {
    BlobId::new(raw).map_err(|err| ServerError::BadRequest {
        code: "INVALID_BLOB_ID",
        message: format!("invalid {field}: {err}"),
    })
}

fn ensure_nonzero_key_version(version: u32, field: &str) -> Result<(), ServerError> {
    if version == 0 {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            message: format!("{field} must be >= 1"),
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn parse_and_verify_envelope_batch(
    state: &AppState,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    raw_envelopes: Vec<WrappedEnvelopeInput>,
    expected_key_version: Option<u32>,
    require_pq_hybrid: bool,
    verify_accounts_active: bool,
    now: DateTime<Utc>,
) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
    if raw_envelopes.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: "at least one wrapped key envelope is required".to_owned(),
        });
    }
    let envelopes: Vec<WrappedKeyEnvelopeRecord> = raw_envelopes
        .into_iter()
        .map(|item| {
            let parsed = parse_wrapped_envelope_input(workspace_id, resource_id, item, now)?;
            if require_pq_hybrid && !parsed.wrap_algorithm.is_hybrid() {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: format!(
                        "server policy requires post-quantum hybrid X25519 + ML-KEM-768 wrapping; rejected classical wrap_algorithm `{}`",
                        parsed.wrap_algorithm.as_str()
                    ),
                });
            }
            if let Some(expected) = expected_key_version {
                if parsed.key_version != expected {
                    return Err(ServerError::Conflict {
                        code: "KEY_VERSION_MISMATCH",
                        message: format!(
                            "envelope key_version {} must match resource key_version {expected}",
                            parsed.key_version
                        ),
                    });
                }
            }
            Ok(parsed)
        })
        .collect::<Result<_, _>>()?;
    if verify_accounts_active {
        verify_recipient_accounts_active(state, &envelopes).await?;
    }
    Ok(envelopes)
}

async fn user_has_active_workspace_role(
    state: &AppState,
    workspace_id: &WorkspaceId,
    user_id: &UserId,
) -> Result<bool, ServerError> {
    let roles = state
        .policy_store
        .list_user_role_assignments(workspace_id, user_id)
        .await?;
    Ok(roles
        .iter()
        .any(|r| r.resource_id.is_none() && r.revoked_at.is_none()))
}

#[allow(clippy::too_many_lines)]
async fn create_resource_envelopes_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path((raw_workspace_id, raw_resource_id)): Path<(String, String)>,
    Json(payload): Json<CreateResourceEnvelopesRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let resource_id = ResourceId::new(raw_resource_id)?;
    let current_blob_id = parse_blob_id(payload.current_blob_id, "current_blob_id")?;
    ensure_nonzero_key_version(payload.key_version, "key_version")?;
    validate_classification_tags(&payload.classification_tags)?;

    let has_envelopes = !payload.envelopes.is_empty();
    let has_workspace_wrapped_dek = payload.workspace_wrapped_dek.is_some();
    if has_envelopes == has_workspace_wrapped_dek {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_ENVELOPE_MODE",
            message: "provide either non-empty `envelopes` (per-device mode) or `workspace_wrapped_dek` (team-pool mode), never both or neither"
                .to_owned(),
        });
    }
    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    if has_workspace_wrapped_dek && is_manifest {
        return Err(ServerError::BadRequest {
            code: "MANIFEST_REQUIRES_DEVICE_ENVELOPES",
            message: "workspace manifest resources must use per-device asymmetric envelopes, not workspace_wrapped_dek"
                .to_owned(),
        });
    }
    if payload.key_version != 1 {
        let message = if is_manifest {
            "initial workspace manifest key_version must be 1".to_owned()
        } else {
            "initial resource key_version must be 1".to_owned()
        };
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            message,
        });
    }

    let now = state.clock.now();
    let (policy_action, scope) = if is_manifest {
        (
            PolicyAction::WorkspaceManage,
            PolicyScope::Workspace {
                workspace_id: workspace_id.clone(),
            },
        )
    } else {
        (
            PolicyAction::KeyWrapCreate,
            PolicyScope::Resource {
                workspace_id: workspace_id.clone(),
                resource_id: resource_id.clone(),
            },
        )
    };
    let caller_device = resolve_required_caller_device(
        &state,
        &claims,
        payload.device_id,
        pop_ref,
        Some(&workspace_id),
        Some(&resource_id),
        "key_wrap_create",
        client_ip,
        now,
    )
    .await?;
    let (_, matched_rule_ids) = enforce_policy_allow(
        &state,
        &claims,
        Some(&step_up),
        client_ip,
        Some(&caller_device),
        policy_action,
        &scope,
        payload.classification_tags.clone(),
        now,
    )
    .await?;
    if has_workspace_wrapped_dek
        && !user_has_active_workspace_role(&state, &workspace_id, &claims.user_id).await?
    {
        return Err(audit_policy_denial(
            &state,
            &claims,
            Some(&caller_device),
            &scope,
            policy_action,
            "WORKSPACE_MEMBERSHIP_REQUIRED",
            &matched_rule_ids,
            client_ip,
            now,
        )
        .await?);
    }

    let blob_commitment_submission = parse_optional_blob_commitment_submission(
        payload.blob_ciphertext_sha256_hex.as_deref(),
        None,
        payload.revision,
        payload.commitment_signature_algorithm.as_deref(),
        payload.commitment_authority_seq,
        payload.commitment_signer_root_generation,
        payload.commitment_signer_roster_seq,
        payload.commitment_signature_b64.as_deref(),
        payload.commitment_pq_signature_b64.as_deref(),
        true,
        state.config.require_blob_commitments,
        &claims.user_id,
        pop_ref,
        &workspace_id,
        &resource_id,
    )?;

    let resource = OpaqueResourceRecord {
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
        current_blob_id,
        current_key_version: payload.key_version,
        classification_tags: payload.classification_tags,
        created_by: claims.user_id.clone(),
        created_at: now,
        updated_at: now,
        wkek_epoch_status: WkekEpochStatus::Active,
        wkek_stale_reason: None,
        wkek_stale_since: None,
        current_blob_sha256: None,
        prev_blob_sha256: None,
        current_revision: 1,
        commitment_authority_seq: None,
        commitment_signer_user_id: None,
        commitment_signer_root_generation: None,
        commitment_signer_roster_seq: None,
        commitment_signer_device_id: None,
        commitment_signature_algorithm: None,
        commitment_signature: None,
        commitment_pq_signature: None,
    };

    if let Some(raw_wrapped_dek) = payload.workspace_wrapped_dek {
        if payload.wkek_commitment.is_some() {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: "wkek_commitment is only permitted on workspace manifest creation"
                    .to_owned(),
            });
        }
        let parsed_dek =
            parse_workspace_wrapped_dek_input(&workspace_id, &resource_id, raw_wrapped_dek, now)?;
        if parsed_dek.key_version != payload.key_version {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_MISMATCH",
                message: format!(
                    "workspace_wrapped_dek key_version {} must match resource key_version {}",
                    parsed_dek.key_version, payload.key_version
                ),
            });
        }
        if state.config.require_signed_rosters
            && state
                .key_vault
                .find_wkek_epoch_commitment(&workspace_id, Some(parsed_dek.wk_version))
                .await?
                .is_none()
        {
            return Err(ServerError::Conflict {
                code: "WKEK_COMMITMENT_REQUIRED",
                message: format!(
                    "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a signed WkekEpochCommitment for workspace `{workspace_id}` wk_version {}",
                    parsed_dek.wk_version
                ),
            });
        }
        let (created_resource, persisted_dek) = state
            .key_vault
            .create_resource_with_workspace_wrapped_dek_and_commitment(
                resource,
                parsed_dek,
                state.config.require_pq_hybrid_kem,
                state.config.enforce_stale_wkek_on_revocation,
                blob_commitment_submission,
                state.config.require_blob_commitments,
            )
            .await?;

        let blob_comm_wire = OptionalBlobCommitmentWireFields::from_record(
            created_resource.blob_commitment()?.as_ref(),
        );
        let mut audit_meta = json!({
            "key_mode": "workspace_wrapped_dek",
            "key_version": created_resource.current_key_version,
            "wk_version": persisted_dek.wk_version,
            "workspace_wrapped_dek_id": persisted_dek.wrapped_dek_id,
            "stored_envelopes": 0,
            "matched_rule_ids": matched_rule_ids,
            "client_ip": client_ip.map(|ip| ip.to_string()),
        });
        enrich_audit_with_blob_commitment(&mut audit_meta, &blob_comm_wire);

        state
            .record_audit_event(
                NewAuditEvent::new(
                    now,
                    claims.user_id,
                    "key_wrap_create",
                    "allow",
                    "CREATED",
                    audit_meta,
                )
                .with_device(Some(caller_device.device_id))
                .with_workspace(Some(workspace_id))
                .with_resource(Some(resource_id)),
            )
            .await?;

        return Ok((
            StatusCode::CREATED,
            Json(CreateResourceEnvelopesResponse {
                workspace_id: created_resource.workspace_id.as_str().to_owned(),
                resource_id: created_resource.resource_id.as_str().to_owned(),
                current_blob_id: created_resource.current_blob_id.as_str().to_owned(),
                current_key_version: created_resource.current_key_version,
                classification_tags: created_resource.classification_tags,
                stored_envelopes: 0,
                envelope_ids: Vec::new(),
                workspace_wrapped: true,
                workspace_wrapped_dek_id: Some(persisted_dek.wrapped_dek_id),
                wk_version: Some(persisted_dek.wk_version),
                wkek_commitment: None,
                current_blob_sha256_hex: blob_comm_wire.current_blob_sha256_hex,
                prev_blob_sha256_hex: blob_comm_wire.prev_blob_sha256_hex,
                current_revision: blob_comm_wire.current_revision,
                commitment_signature_algorithm: blob_comm_wire.commitment_signature_algorithm,
                commitment_authority_seq: blob_comm_wire.commitment_authority_seq,
                commitment_signer_user_id: blob_comm_wire.commitment_signer_user_id,
                commitment_signer_root_generation: blob_comm_wire.commitment_signer_root_generation,
                commitment_signer_roster_seq: blob_comm_wire.commitment_signer_roster_seq,
                commitment_signer_device_id: blob_comm_wire.commitment_signer_device_id,
                commitment_signature_b64: blob_comm_wire.commitment_signature_b64,
                commitment_pq_signature_b64: blob_comm_wire.commitment_pq_signature_b64,
                created_at: created_resource.created_at,
            }),
        ));
    }

    let commitment_submission = payload
        .wkek_commitment
        .map(|raw| {
            build_wkek_commitment_submission(
                raw,
                &claims.user_id,
                pop_ref.map(|p| &p.device.device_id),
                state.config.require_pq_hybrid_kem,
                now,
            )
        })
        .transpose()?;

    // For manifest targets, active account status and active workspace-level membership are
    // validated atomically inside `create_resource_with_envelopes_and_blob_commitment` under the
    // ADR-005 §3.4.1 Level 1 -> Level 2 -> Level 3b -> Level 4 -> Level 5 lock hierarchy (H-2).
    let envelopes = parse_and_verify_envelope_batch(
        &state,
        &workspace_id,
        &resource_id,
        payload.envelopes,
        Some(payload.key_version),
        state.config.require_pq_hybrid_kem,
        !is_manifest,
        now,
    )
    .await?;
    let (created_resource, persisted_envelopes, persisted_commitment) = state
        .key_vault
        .create_resource_with_envelopes_and_blob_commitment(
            resource,
            envelopes,
            commitment_submission,
            state.config.require_signed_rosters,
            blob_commitment_submission,
            state.config.require_blob_commitments,
        )
        .await?;
    let envelope_ids: Vec<Uuid> = persisted_envelopes.iter().map(|e| e.envelope_id).collect();
    let stored_envelopes = u64::try_from(envelope_ids.len()).unwrap_or(u64::MAX);
    let commitment_dto = persisted_commitment
        .as_ref()
        .map(WkekEpochCommitmentDto::from_record)
        .transpose()?;
    let blob_comm_wire =
        OptionalBlobCommitmentWireFields::from_record(created_resource.blob_commitment()?.as_ref());

    let mut audit_meta = json!({
        "key_mode": "device_envelopes",
        "key_version": created_resource.current_key_version,
        "stored_envelopes": stored_envelopes,
        "matched_rule_ids": matched_rule_ids,
        "client_ip": client_ip.map(|ip| ip.to_string()),
    });
    if let (Some(comm), Some(obj)) = (commitment_dto.as_ref(), audit_meta.as_object_mut()) {
        obj.insert(
            "wkek_commitment_hash_hex".to_owned(),
            serde_json::Value::String(comm.commitment_hash_hex.clone()),
        );
    }
    enrich_audit_with_blob_commitment(&mut audit_meta, &blob_comm_wire);

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "key_wrap_create",
                "allow",
                "CREATED",
                audit_meta,
            )
            .with_device(Some(caller_device.device_id))
            .with_workspace(Some(workspace_id))
            .with_resource(Some(resource_id)),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateResourceEnvelopesResponse {
            workspace_id: created_resource.workspace_id.as_str().to_owned(),
            resource_id: created_resource.resource_id.as_str().to_owned(),
            current_blob_id: created_resource.current_blob_id.as_str().to_owned(),
            current_key_version: created_resource.current_key_version,
            classification_tags: created_resource.classification_tags,
            stored_envelopes,
            envelope_ids,
            workspace_wrapped: false,
            workspace_wrapped_dek_id: None,
            wk_version: None,
            wkek_commitment: commitment_dto,
            current_blob_sha256_hex: blob_comm_wire.current_blob_sha256_hex,
            prev_blob_sha256_hex: blob_comm_wire.prev_blob_sha256_hex,
            current_revision: blob_comm_wire.current_revision,
            commitment_signature_algorithm: blob_comm_wire.commitment_signature_algorithm,
            commitment_authority_seq: blob_comm_wire.commitment_authority_seq,
            commitment_signer_user_id: blob_comm_wire.commitment_signer_user_id,
            commitment_signer_root_generation: blob_comm_wire.commitment_signer_root_generation,
            commitment_signer_roster_seq: blob_comm_wire.commitment_signer_roster_seq,
            commitment_signer_device_id: blob_comm_wire.commitment_signer_device_id,
            commitment_signature_b64: blob_comm_wire.commitment_signature_b64,
            commitment_pq_signature_b64: blob_comm_wire.commitment_pq_signature_b64,
            created_at: created_resource.created_at,
        }),
    ))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn parse_optional_blob_commitment_submission(
    raw_sha256_hex: Option<&str>,
    expected_revision: Option<u64>,
    revision: Option<u64>,
    raw_sig_alg: Option<&str>,
    authority_seq: Option<u64>,
    signer_root_generation: Option<u64>,
    signer_roster_seq: Option<u64>,
    raw_signature_b64: Option<&str>,
    raw_pq_signature_b64: Option<&str>,
    is_create: bool,
    require_blob_commitments: bool,
    caller_user_id: &UserId,
    pop_ref: Option<&VerifiedDevicePop>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
) -> Result<Option<BlobCommitmentSubmission>, ServerError> {
    let any_present = raw_sha256_hex.is_some()
        || expected_revision.is_some()
        || revision.is_some()
        || raw_sig_alg.is_some()
        || authority_seq.is_some()
        || signer_root_generation.is_some()
        || signer_roster_seq.is_some()
        || raw_signature_b64.is_some()
        || raw_pq_signature_b64.is_some();

    if !any_present {
        if require_blob_commitments {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message:
                    "VEIL_REQUIRE_BLOB_COMMITMENTS=true requires a signed BlobFreshnessCommitment"
                        .to_owned(),
            });
        }
        tracing::info!(
            event = "legacy_commitment_absent",
            workspace_id = %workspace_id,
            resource_id = %resource_id,
            user_id = %caller_user_id,
            is_create,
            "processing request without BlobFreshnessCommitment (VEIL_REQUIRE_BLOB_COMMITMENTS=false)"
        );
        return Ok(None);
    }

    let pop = pop_ref.ok_or(ServerError::DpopProofMissing)?;
    if pop.device.status != DeviceKeyStatus::Active {
        return Err(ServerError::DpopDeviceRevoked);
    }

    let sha_hex = raw_sha256_hex.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "blob ciphertext sha256 hex is required when submitting a BlobFreshnessCommitment"
            .to_owned(),
    })?;
    let rev = revision.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "revision is required when submitting a BlobFreshnessCommitment".to_owned(),
    })?;
    if is_create && rev != 1 {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "initial resource create BlobFreshnessCommitment must specify revision = 1"
                .to_owned(),
        });
    }
    if rev == 0 || i64::try_from(rev).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "revision must be >= 1 and fit in 64-bit signed integer".to_owned(),
        });
    }
    if let Some(exp_rev) = expected_revision
        && (exp_rev == 0 || i64::try_from(exp_rev).is_err())
    {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message:
                "expected_revision must be >= 1 and fit in 64-bit signed integer when provided"
                    .to_owned(),
        });
    }
    let auth_seq = authority_seq.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "commitment_authority_seq is required when submitting a BlobFreshnessCommitment"
            .to_owned(),
    })?;
    let root_gen = signer_root_generation.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "commitment_signer_root_generation is required when submitting a BlobFreshnessCommitment".to_owned(),
    })?;
    let roster_seq = signer_roster_seq.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message:
            "commitment_signer_roster_seq is required when submitting a BlobFreshnessCommitment"
                .to_owned(),
    })?;
    let sig_b64 = raw_signature_b64.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "commitment_signature_b64 is required when submitting a BlobFreshnessCommitment"
            .to_owned(),
    })?;
    if auth_seq == 0
        || i64::try_from(auth_seq).is_err()
        || root_gen == 0
        || i64::try_from(root_gen).is_err()
        || roster_seq == 0
        || i64::try_from(roster_seq).is_err()
    {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "commitment_authority_seq, commitment_signer_root_generation, and commitment_signer_roster_seq must all be >= 1 and fit in 64-bit signed integer".to_owned(),
        });
    }

    let blob_sha256 = decode_blob_sha256_hex(sha_hex, "blob_ciphertext_sha256_hex")?;
    let (signature_algorithm, pq_signature) = parse_blob_commitment_algorithm(
        raw_sig_alg.unwrap_or(SigningAlgorithm::Ed25519.as_str()),
        raw_pq_signature_b64,
    )?;
    let signature = decode_blob_commitment_signature_b64(sig_b64)?;

    Ok(Some(BlobCommitmentSubmission {
        expected_revision,
        revision: rev,
        blob_sha256,
        authority_seq: auth_seq,
        signer_user_id: caller_user_id.clone(),
        signer_root_generation: root_gen,
        signer_roster_seq: roster_seq,
        signer_device_id: pop.device.device_id.clone(),
        signature_algorithm,
        signature,
        pq_signature,
    }))
}

fn enrich_audit_with_blob_commitment(
    audit_meta: &mut serde_json::Value,
    wire: &OptionalBlobCommitmentWireFields,
) {
    if let (Some(rev), Some(sha), Some(auth_seq), Some(obj)) = (
        wire.current_revision,
        wire.current_blob_sha256_hex.as_ref(),
        wire.commitment_authority_seq,
        audit_meta.as_object_mut(),
    ) {
        obj.insert("current_revision".to_owned(), serde_json::Value::from(rev));
        obj.insert(
            "current_blob_sha256_hex".to_owned(),
            serde_json::Value::String(sha.clone()),
        );
        obj.insert(
            "commitment_authority_seq".to_owned(),
            serde_json::Value::from(auth_seq),
        );
    }
}

#[allow(clippy::too_many_lines)]
async fn commit_resource_blob_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path((raw_workspace_id, raw_resource_id)): Path<(String, String)>,
    Json(payload): Json<CommitResourceBlobRequest>,
) -> Result<Json<CommitResourceBlobResponse>, ServerError> {
    // [H-3] ADR-005 §3.5.2 & §3.6: unconditionally require an active per-request Ed25519 DPoP
    // proof on `/commitment` (for both signed and rolling-compat unsigned CAS calls), ensuring
    // ABAC device-posture Deny rules always see `Some(&pop.device)` and audit logs record the
    // authenticated actor device.
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    if pop.device.status != DeviceKeyStatus::Active {
        return Err(ServerError::DpopDeviceRevoked);
    }

    let has_any_commitment = payload.new_blob_sha256_hex.is_some()
        || payload.new_revision.is_some()
        || payload.commitment_signature_algorithm.is_some()
        || payload.commitment_authority_seq.is_some()
        || payload.commitment_signer_root_generation.is_some()
        || payload.commitment_signer_roster_seq.is_some()
        || payload.commitment_signature_b64.is_some()
        || payload.commitment_pq_signature_b64.is_some();

    if !has_any_commitment
        && (state.config.require_blob_commitments || state.config.require_signed_rosters)
    {
        return Err(ServerError::Conflict {
            code: "BLOB_COMMITMENT_REQUIRED",
            message: "signed BlobFreshnessCommitment is required for resource blob updates"
                .to_owned(),
        });
    }
    let pop_device = Some(&pop.device);

    let client_ip = observed_ip.abac_client_ip();
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let resource_id = ResourceId::new(raw_resource_id)?;
    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    let scope = manifest_or_resource_scope(&workspace_id, &resource_id, is_manifest);
    let now = state.clock.now();

    let maybe_resource = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?;
    let resource_tags = maybe_resource
        .as_ref()
        .map_or_else(Vec::new, |r| r.classification_tags.clone());

    let matched_rule_ids = if is_manifest {
        // Workspace manifest same-key CAS: allow workspace-level Editor/Admin/Owner via
        // KeyWrapCreate, falling back to WorkspaceManage ONLY when KeyWrapCreate was denied
        // solely due to an ABAC allowlist (`ABAC_POLICY_NOT_SATISFIED`) — strictly rejecting
        // Viewers, resource-only guests, VIEW_ONLY_CONSTRAINT, and explicit ABAC Deny rules.
        let policy_inputs = load_request_policy_inputs(
            &state,
            &claims,
            Some(&step_up),
            client_ip,
            pop_device,
            &scope,
            resource_tags,
            now,
        )
        .await?;
        match evaluate_policy(
            &policy_inputs.principal,
            &policy_inputs.context,
            PolicyAction::KeyWrapCreate,
            &scope,
            &policy_inputs.role_assignments,
            &policy_inputs.abac_rules,
        ) {
            PolicyDecision::Allow {
                capabilities,
                matched_rule_ids,
            } => {
                if capabilities.access_mode == AccessMode::ViewOnly {
                    return Err(audit_policy_denial(
                        &state,
                        &claims,
                        pop_device,
                        &scope,
                        PolicyAction::KeyWrapCreate,
                        "VIEW_ONLY_CONSTRAINT",
                        &matched_rule_ids,
                        client_ip,
                        now,
                    )
                    .await?);
                }
                matched_rule_ids
            }
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                ..
            } => match evaluate_policy(
                &policy_inputs.principal,
                &policy_inputs.context,
                PolicyAction::WorkspaceManage,
                &scope,
                &policy_inputs.role_assignments,
                &policy_inputs.abac_rules,
            ) {
                PolicyDecision::Allow {
                    capabilities,
                    matched_rule_ids,
                } => {
                    if capabilities.access_mode == AccessMode::ViewOnly {
                        return Err(audit_policy_denial(
                            &state,
                            &claims,
                            pop_device,
                            &scope,
                            PolicyAction::WorkspaceManage,
                            "VIEW_ONLY_CONSTRAINT",
                            &matched_rule_ids,
                            client_ip,
                            now,
                        )
                        .await?);
                    }
                    matched_rule_ids
                }
                PolicyDecision::Deny {
                    reason,
                    matched_rule_ids,
                } => {
                    return Err(audit_policy_denial(
                        &state,
                        &claims,
                        pop_device,
                        &scope,
                        PolicyAction::WorkspaceManage,
                        reason,
                        &matched_rule_ids,
                        client_ip,
                        now,
                    )
                    .await?);
                }
            },
            PolicyDecision::Deny {
                reason,
                matched_rule_ids,
            } => {
                return Err(audit_policy_denial(
                    &state,
                    &claims,
                    pop_device,
                    &scope,
                    PolicyAction::KeyWrapCreate,
                    reason,
                    &matched_rule_ids,
                    client_ip,
                    now,
                )
                .await?);
            }
        }
    } else {
        let (_, matched) = enforce_policy_allow(
            &state,
            &claims,
            Some(&step_up),
            client_ip,
            pop_device,
            PolicyAction::KeyUnwrapEdit,
            &scope,
            resource_tags,
            now,
        )
        .await?;
        matched
    };

    let expected_blob_id = parse_blob_id(payload.expected_blob_id, "expected_blob_id")?;
    ensure_nonzero_key_version(payload.expected_key_version, "expected_key_version")?;
    let new_blob_id = parse_blob_id(payload.new_blob_id, "new_blob_id")?;

    if !has_any_commitment {
        if payload.expected_blob_sha256_hex.is_some() || payload.expected_revision.is_some() {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: "unsigned legacy CAS cannot assert expected_blob_sha256_hex or expected_revision".to_owned(),
            });
        }
        let updated = state
            .key_vault
            .commit_resource_blob_legacy_unsigned(CommitResourceBlobLegacyCasInput {
                workspace_id: workspace_id.clone(),
                resource_id: resource_id.clone(),
                expected_blob_id,
                expected_key_version: payload.expected_key_version,
                new_blob_id,
                enforce_stale_wkek: state.config.enforce_stale_wkek_on_revocation,
                now,
            })
            .await?;

        state
            .record_audit_event(
                NewAuditEvent::new(
                    now,
                    claims.user_id,
                    "resource_blob_commitment_commit",
                    "allow",
                    "COMMITTED_LEGACY_UNSIGNED",
                    json!({
                        "is_manifest": is_manifest,
                        "legacy_unsigned_cas": true,
                        "key_version": updated.current_key_version,
                        "current_blob_id": updated.current_blob_id.as_str(),
                        "matched_rule_ids": matched_rule_ids,
                        "client_ip": client_ip.map(|ip| ip.to_string()),
                    }),
                )
                .with_device(Some(pop.device.device_id))
                .with_workspace(Some(workspace_id))
                .with_resource(Some(resource_id)),
            )
            .await?;

        return Ok(Json(CommitResourceBlobResponse {
            workspace_id: updated.workspace_id.as_str().to_owned(),
            resource_id: updated.resource_id.as_str().to_owned(),
            current_blob_id: updated.current_blob_id.as_str().to_owned(),
            current_key_version: updated.current_key_version,
            current_revision: None,
            current_blob_sha256_hex: None,
            prev_blob_sha256_hex: None,
            commitment_signature_algorithm: None,
            commitment_authority_seq: None,
            commitment_signer_user_id: None,
            commitment_signer_root_generation: None,
            commitment_signer_roster_seq: None,
            commitment_signer_device_id: None,
            commitment_signature_b64: None,
            commitment_pq_signature_b64: None,
            updated_at: updated.updated_at,
        }));
    }

    let expected_blob_sha256 = payload
        .expected_blob_sha256_hex
        .as_deref()
        .map(|h| decode_blob_sha256_hex(h, "expected_blob_sha256_hex"))
        .transpose()?;
    if let Some(exp_rev) = payload.expected_revision
        && (exp_rev == 0 || i64::try_from(exp_rev).is_err())
    {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message:
                "expected_revision must be >= 1 and fit in 64-bit signed integer when provided"
                    .to_owned(),
        });
    }
    let raw_new_sha =
        payload
            .new_blob_sha256_hex
            .as_deref()
            .ok_or_else(|| ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message:
                    "new_blob_sha256_hex is required when submitting a BlobFreshnessCommitment"
                        .to_owned(),
            })?;
    let new_blob_sha256 = decode_blob_sha256_hex(raw_new_sha, "new_blob_sha256_hex")?;
    let new_revision = payload
        .new_revision
        .ok_or_else(|| ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "new_revision is required when submitting a BlobFreshnessCommitment"
                .to_owned(),
        })?;
    let commitment_authority_seq =
        payload
            .commitment_authority_seq
            .ok_or_else(|| ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message:
                    "commitment_authority_seq is required when submitting a BlobFreshnessCommitment"
                        .to_owned(),
            })?;
    let commitment_signer_root_generation =
        payload
            .commitment_signer_root_generation
            .ok_or_else(|| ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "commitment_signer_root_generation is required when submitting a BlobFreshnessCommitment".to_owned(),
            })?;
    let commitment_signer_roster_seq =
        payload
            .commitment_signer_roster_seq
            .ok_or_else(|| {
                ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message:
                "commitment_signer_roster_seq is required when submitting a BlobFreshnessCommitment"
                    .to_owned(),
        }
            })?;
    let raw_signature_b64 =
        payload
            .commitment_signature_b64
            .as_deref()
            .ok_or_else(|| ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message:
                    "commitment_signature_b64 is required when submitting a BlobFreshnessCommitment"
                        .to_owned(),
            })?;
    if new_revision == 0
        || i64::try_from(new_revision).is_err()
        || commitment_authority_seq == 0
        || i64::try_from(commitment_authority_seq).is_err()
        || commitment_signer_root_generation == 0
        || i64::try_from(commitment_signer_root_generation).is_err()
        || commitment_signer_roster_seq == 0
        || i64::try_from(commitment_signer_roster_seq).is_err()
    {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "new_revision, commitment_authority_seq, commitment_signer_root_generation, and commitment_signer_roster_seq must all be >= 1 and fit in 64-bit signed integer".to_owned(),
        });
    }
    let raw_sig_alg = payload
        .commitment_signature_algorithm
        .as_deref()
        .unwrap_or("ed25519");
    let (signature_algorithm, pq_signature) = parse_blob_commitment_algorithm(
        raw_sig_alg,
        payload.commitment_pq_signature_b64.as_deref(),
    )?;
    let signature = decode_blob_commitment_signature_b64(raw_signature_b64)?;

    let updated = state
        .key_vault
        .commit_resource_blob(CommitResourceBlobInput {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            expected_blob_id,
            expected_key_version: payload.expected_key_version,
            expected_blob_sha256,
            expected_revision: payload.expected_revision,
            new_blob_id,
            new_blob_sha256,
            new_revision,
            authority_seq: commitment_authority_seq,
            signer_user_id: claims.user_id.clone(),
            signer_root_generation: commitment_signer_root_generation,
            signer_roster_seq: commitment_signer_roster_seq,
            signer_device_id: pop.device.device_id.clone(),
            signature_algorithm,
            signature,
            pq_signature,
            enforce_stale_wkek: state.config.enforce_stale_wkek_on_revocation,
            now,
        })
        .await?;

    let comm = updated.blob_commitment()?.ok_or_else(|| {
        ServerError::Internal("commit_resource_blob returned uncommitted resource".to_owned())
    })?;
    let current_blob_sha256_hex = hex::encode(comm.current_blob_sha256);
    let prev_blob_sha256_hex = hex::encode(comm.prev_blob_sha256);
    let commitment_signature_b64 = BASE64_STANDARD.encode(comm.signature);
    let commitment_pq_signature_b64 = comm
        .pq_signature
        .as_deref()
        .map(|pq| BASE64_STANDARD.encode(pq));

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "resource_blob_commitment_commit",
                "allow",
                "COMMITTED",
                json!({
                    "is_manifest": is_manifest,
                    "key_version": updated.current_key_version,
                    "current_revision": comm.current_revision,
                    "current_blob_id": updated.current_blob_id.as_str(),
                    "current_blob_sha256_hex": current_blob_sha256_hex,
                    "prev_blob_sha256_hex": prev_blob_sha256_hex,
                    "commitment_authority_seq": comm.authority_seq,
                    "commitment_signer_root_generation": comm.signer_root_generation,
                    "commitment_signer_roster_seq": comm.signer_roster_seq,
                    "matched_rule_ids": matched_rule_ids,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(pop.device.device_id))
            .with_workspace(Some(workspace_id))
            .with_resource(Some(resource_id)),
        )
        .await?;

    Ok(Json(CommitResourceBlobResponse {
        workspace_id: updated.workspace_id.as_str().to_owned(),
        resource_id: updated.resource_id.as_str().to_owned(),
        current_blob_id: updated.current_blob_id.as_str().to_owned(),
        current_key_version: updated.current_key_version,
        current_revision: Some(comm.current_revision),
        current_blob_sha256_hex: Some(current_blob_sha256_hex),
        prev_blob_sha256_hex: Some(prev_blob_sha256_hex),
        commitment_signature_algorithm: Some(comm.signature_algorithm.as_str().to_owned()),
        commitment_authority_seq: Some(comm.authority_seq),
        commitment_signer_user_id: Some(comm.signer_user_id.as_str().to_owned()),
        commitment_signer_root_generation: Some(comm.signer_root_generation),
        commitment_signer_roster_seq: Some(comm.signer_roster_seq),
        commitment_signer_device_id: Some(comm.signer_device_id.as_str().to_owned()),
        commitment_signature_b64: Some(commitment_signature_b64),
        commitment_pq_signature_b64,
        updated_at: updated.updated_at,
    }))
}

fn manifest_or_resource_scope(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    is_manifest: bool,
) -> PolicyScope {
    if is_manifest {
        PolicyScope::Workspace {
            workspace_id: workspace_id.clone(),
        }
    } else {
        PolicyScope::Resource {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn share_resource_envelopes_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path((raw_workspace_id, raw_resource_id)): Path<(String, String)>,
    Json(payload): Json<ShareResourceEnvelopesRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let resource_id = ResourceId::new(raw_resource_id)?;
    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    let now = state.clock.now();
    let scope = manifest_or_resource_scope(&workspace_id, &resource_id, is_manifest);
    let caller_device = resolve_required_caller_device(
        &state,
        &claims,
        payload.device_id,
        pop_ref,
        Some(&workspace_id),
        Some(&resource_id),
        "key_share",
        client_ip,
        now,
    )
    .await?;

    let maybe_resource = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?;
    let resource_tags = maybe_resource
        .as_ref()
        .map_or_else(Vec::new, |r| r.classification_tags.clone());

    let (_, matched_rule_ids) = enforce_policy_allow(
        &state,
        &claims,
        Some(&step_up),
        client_ip,
        Some(&caller_device),
        PolicyAction::KeyShare,
        &scope,
        resource_tags,
        now,
    )
    .await?;

    let resource = maybe_resource
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
    // For manifest targets, active account status and active workspace-level membership are
    // validated atomically inside `store_wrapped_envelopes_batch` under the ADR-005 §3.4.1
    // Level 1 -> Level 2 -> Level 3b -> Level 4 -> Level 5 lock hierarchy (H-2).
    let envelopes = parse_and_verify_envelope_batch(
        &state,
        &workspace_id,
        &resource_id,
        payload.envelopes,
        None,
        state.config.require_pq_hybrid_kem,
        !is_manifest,
        now,
    )
    .await?;

    let persisted = state
        .key_vault
        .store_wrapped_envelopes_batch(
            &workspace_id,
            &resource_id,
            envelopes,
            state.config.enforce_stale_wkek_on_revocation,
        )
        .await?;
    let envelope_ids: Vec<Uuid> = persisted.iter().map(|e| e.envelope_id).collect();
    let recipient_device_ids: Vec<String> = persisted
        .iter()
        .map(|e| e.recipient_device_id.as_str().to_owned())
        .collect();
    let shared_envelopes = u64::try_from(envelope_ids.len()).unwrap_or(u64::MAX);

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "key_share",
                "allow",
                "SHARED",
                json!({
                    "key_version": resource.current_key_version,
                    "shared_envelopes": shared_envelopes,
                    "recipient_device_ids": recipient_device_ids,
                    "matched_rule_ids": matched_rule_ids,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(caller_device.device_id))
            .with_workspace(Some(workspace_id.clone()))
            .with_resource(Some(resource_id.clone())),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(ShareResourceEnvelopesResponse {
            workspace_id: workspace_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            key_version: resource.current_key_version,
            shared_envelopes,
            envelope_ids,
        }),
    ))
}

#[allow(clippy::too_many_lines)]
async fn rotate_keys_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<KeyRotateRequest>,
) -> Result<Json<KeyRotateResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let workspace_id = WorkspaceId::new(payload.workspace_id)?;
    let resource_id = ResourceId::new(payload.resource_id)?;
    let new_blob_id = parse_blob_id(payload.new_blob_id, "new_blob_id")?;
    ensure_nonzero_key_version(payload.new_key_version, "new_key_version")?;
    if let Some(expected_current) = payload.expected_current_key_version {
        ensure_nonzero_key_version(expected_current, "expected_current_key_version")?;
    }

    let has_envelopes = !payload.envelopes.is_empty();
    let has_workspace_wrapped_dek = payload.workspace_wrapped_dek.is_some();
    if has_envelopes == has_workspace_wrapped_dek {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_ENVELOPE_MODE",
            message: "provide either non-empty `envelopes` (per-device mode) or `workspace_wrapped_dek` (team-pool mode), never both or neither"
                .to_owned(),
        });
    }
    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    if has_workspace_wrapped_dek && is_manifest {
        return Err(ServerError::BadRequest {
            code: "MANIFEST_REQUIRES_DEVICE_ENVELOPES",
            message: "workspace manifest resources must use per-device asymmetric envelopes, not workspace_wrapped_dek"
                .to_owned(),
        });
    }

    let now = state.clock.now();
    let scope = manifest_or_resource_scope(&workspace_id, &resource_id, is_manifest);
    let caller_device = resolve_required_caller_device(
        &state,
        &claims,
        payload.device_id,
        pop_ref,
        Some(&workspace_id),
        Some(&resource_id),
        "key_rotate",
        client_ip,
        now,
    )
    .await?;

    let maybe_resource = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?;
    let resource_tags = maybe_resource
        .as_ref()
        .map_or_else(Vec::new, |r| r.classification_tags.clone());

    let policy_inputs = load_request_policy_inputs(
        &state,
        &claims,
        Some(&step_up),
        client_ip,
        Some(&caller_device),
        &scope,
        resource_tags,
        now,
    )
    .await?;

    let rotate_decision = evaluate_policy(
        &policy_inputs.principal,
        &policy_inputs.context,
        PolicyAction::KeyRotate,
        &scope,
        &policy_inputs.role_assignments,
        &policy_inputs.abac_rules,
    );

    let (matched_rule_ids, require_existing_team_pool) = match rotate_decision {
        PolicyDecision::Allow {
            matched_rule_ids, ..
        } => (matched_rule_ids, false),
        PolicyDecision::Deny {
            reason,
            matched_rule_ids,
        } => {
            // Editor lazy DEK rotation fallback (#160.2): strictly when KeyRotate denied
            // SOLELY due to `ROLE_INSUFFICIENT` (never ABAC deny) on a non-manifest
            // `workspace_wrapped_dek` request. Evaluate BOTH `KeyUnwrapEdit` AND the complete
            // `KeyRotate` ABAC policy (including `Allow` allowlists and `Deny` rules) against
            // the exact same policy snapshot — strictly before touching `workspace_wrapped_deks`
            // or the manifest `wk_version` — and enforce `require_existing_team_pool = true`
            // atomically inside the KeyVaultStore transaction.
            if reason == "ROLE_INSUFFICIENT"
                && !is_manifest
                && payload.workspace_wrapped_dek.is_some()
            {
                match evaluate_editor_team_pool_rotation_policy(
                    &policy_inputs.principal,
                    &policy_inputs.context,
                    &scope,
                    &policy_inputs.role_assignments,
                    &policy_inputs.abac_rules,
                ) {
                    PolicyDecision::Allow {
                        matched_rule_ids: fallback_rule_ids,
                        ..
                    } => (fallback_rule_ids, true),
                    PolicyDecision::Deny {
                        reason: fallback_reason,
                        matched_rule_ids: fallback_rule_ids,
                    } => {
                        return Err(audit_policy_denial(
                            &state,
                            &claims,
                            Some(&caller_device),
                            &scope,
                            PolicyAction::KeyRotate,
                            fallback_reason,
                            &fallback_rule_ids,
                            client_ip,
                            now,
                        )
                        .await?);
                    }
                }
            } else {
                return Err(audit_policy_denial(
                    &state,
                    &claims,
                    Some(&caller_device),
                    &scope,
                    PolicyAction::KeyRotate,
                    reason,
                    &matched_rule_ids,
                    client_ip,
                    now,
                )
                .await?);
            }
        }
    };

    if has_workspace_wrapped_dek
        && !user_has_active_workspace_role(&state, &workspace_id, &claims.user_id).await?
    {
        return Err(audit_policy_denial(
            &state,
            &claims,
            Some(&caller_device),
            &scope,
            PolicyAction::KeyRotate,
            "WORKSPACE_MEMBERSHIP_REQUIRED",
            &matched_rule_ids,
            client_ip,
            now,
        )
        .await?);
    }

    let blob_commitment_submission = parse_optional_blob_commitment_submission(
        payload.new_blob_ciphertext_sha256_hex.as_deref(),
        payload.expected_revision,
        payload.new_revision,
        payload.commitment_signature_algorithm.as_deref(),
        payload.commitment_authority_seq,
        payload.commitment_signer_root_generation,
        payload.commitment_signer_roster_seq,
        payload.commitment_signature_b64.as_deref(),
        payload.commitment_pq_signature_b64.as_deref(),
        false,
        state.config.require_blob_commitments,
        &claims.user_id,
        pop_ref,
        &workspace_id,
        &resource_id,
    )?;

    let strict_pq = state.config.require_pq_hybrid_kem || payload.require_pq;
    let (result, persisted_commitment, key_mode) = if let Some(raw_wrapped_dek) =
        payload.workspace_wrapped_dek
    {
        if payload.wkek_commitment.is_some() {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: "wkek_commitment is only permitted on workspace manifest rotations"
                    .to_owned(),
            });
        }
        let parsed_dek =
            parse_workspace_wrapped_dek_input(&workspace_id, &resource_id, raw_wrapped_dek, now)?;
        if parsed_dek.key_version != payload.new_key_version {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_MISMATCH",
                message: format!(
                    "workspace_wrapped_dek key_version {} must match new_key_version {}",
                    parsed_dek.key_version, payload.new_key_version
                ),
            });
        }
        if state.config.require_signed_rosters
            && state
                .key_vault
                .find_wkek_epoch_commitment(&workspace_id, Some(parsed_dek.wk_version))
                .await?
                .is_none()
        {
            return Err(ServerError::Conflict {
                code: "WKEK_COMMITMENT_REQUIRED",
                message: format!(
                    "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a signed WkekEpochCommitment for workspace `{workspace_id}` wk_version {}",
                    parsed_dek.wk_version
                ),
            });
        }
        let rotated = match state
            .key_vault
            .rotate_resource_workspace_wrapped_dek_and_commitment(
                &workspace_id,
                &resource_id,
                new_blob_id,
                payload.new_key_version,
                payload.expected_current_key_version,
                require_existing_team_pool,
                strict_pq,
                state.config.enforce_stale_wkek_on_revocation,
                parsed_dek,
                blob_commitment_submission,
                state.config.require_blob_commitments,
                now,
            )
            .await
        {
            Ok(rotated) => rotated,
            Err(ServerError::PolicyDenied {
                code: "ROLE_INSUFFICIENT",
                ..
            }) if require_existing_team_pool => {
                return Err(audit_policy_denial(
                    &state,
                    &claims,
                    Some(&caller_device),
                    &scope,
                    PolicyAction::KeyRotate,
                    "ROLE_INSUFFICIENT",
                    &[],
                    client_ip,
                    now,
                )
                .await?);
            }
            Err(err) => return Err(err),
        };
        (rotated, None, "workspace_wrapped_dek")
    } else {
        let commitment_submission = payload
            .wkek_commitment
            .map(|raw| {
                build_wkek_commitment_submission(
                    raw,
                    &claims.user_id,
                    pop_ref.map(|p| &p.device.device_id),
                    strict_pq,
                    now,
                )
            })
            .transpose()?;

        // For manifest rotations, membership, active account status, strict-PQ classical blockers
        // (`409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`), hybrid-wrap enforcement
        // (`400 PQ_HYBRID_KEM_REQUIRED`), and 100% roster completeness
        // (`409 ROTATION_ROSTER_INCOMPLETE`) are validated atomically inside
        // `rotate_resource_keys_with_blob_commitment` under L1 -> L2 -> L3b -> L4 -> L5.
        let envelopes = parse_and_verify_envelope_batch(
            &state,
            &workspace_id,
            &resource_id,
            payload.envelopes,
            None,
            !is_manifest && strict_pq,
            !is_manifest,
            now,
        )
        .await?;

        let (rotated, persisted_comm) = state
            .key_vault
            .rotate_resource_keys_with_blob_commitment(
                &workspace_id,
                &resource_id,
                new_blob_id,
                payload.new_key_version,
                payload.expected_current_key_version,
                envelopes,
                strict_pq,
                commitment_submission,
                state.config.require_signed_rosters,
                blob_commitment_submission,
                state.config.require_blob_commitments,
                now,
            )
            .await?;
        (rotated, persisted_comm, "device_envelopes")
    };

    let workspace_wrapped_dek_id = result
        .workspace_wrapped_dek
        .as_ref()
        .map(|w| w.wrapped_dek_id);
    let wk_version = result.workspace_wrapped_dek.as_ref().map(|w| w.wk_version);
    let revoked_previous_workspace_wrapped_deks =
        if result.revoked_previous_workspace_wrapped_deks > 0 || workspace_wrapped_dek_id.is_some()
        {
            Some(result.revoked_previous_workspace_wrapped_deks)
        } else {
            None
        };
    let commitment_dto = persisted_commitment
        .as_ref()
        .map(WkekEpochCommitmentDto::from_record)
        .transpose()?;
    let blob_comm_wire =
        OptionalBlobCommitmentWireFields::from_record(result.resource.blob_commitment()?.as_ref());

    let mut audit_meta = json!({
        "key_mode": key_mode,
        "new_key_version": result.resource.current_key_version,
        "wk_version": wk_version,
        "workspace_wrapped_dek_id": workspace_wrapped_dek_id,
        "revoked_previous_envelopes": result.revoked_previous_envelopes,
        "revoked_previous_workspace_wrapped_deks": result.revoked_previous_workspace_wrapped_deks,
        "stored_new_envelopes": result.stored_new_envelopes,
        "require_pq": strict_pq,
        "matched_rule_ids": matched_rule_ids,
        "client_ip": client_ip.map(|ip| ip.to_string()),
    });
    if let (Some(comm), Some(obj)) = (commitment_dto.as_ref(), audit_meta.as_object_mut()) {
        obj.insert(
            "wkek_commitment_hash_hex".to_owned(),
            serde_json::Value::String(comm.commitment_hash_hex.clone()),
        );
    }
    enrich_audit_with_blob_commitment(&mut audit_meta, &blob_comm_wire);

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "key_rotate",
                "allow",
                "ROTATED",
                audit_meta,
            )
            .with_device(Some(caller_device.device_id))
            .with_workspace(Some(workspace_id))
            .with_resource(Some(resource_id)),
        )
        .await?;

    Ok(Json(KeyRotateResponse {
        workspace_id: result.resource.workspace_id.as_str().to_owned(),
        resource_id: result.resource.resource_id.as_str().to_owned(),
        current_blob_id: result.resource.current_blob_id.as_str().to_owned(),
        current_key_version: result.resource.current_key_version,
        revoked_previous_envelopes: result.revoked_previous_envelopes,
        stored_new_envelopes: result.stored_new_envelopes,
        revoked_previous_workspace_wrapped_deks,
        workspace_wrapped_dek_id,
        wk_version,
        wkek_commitment: commitment_dto,
        current_blob_sha256_hex: blob_comm_wire.current_blob_sha256_hex,
        prev_blob_sha256_hex: blob_comm_wire.prev_blob_sha256_hex,
        current_revision: blob_comm_wire.current_revision,
        commitment_signature_algorithm: blob_comm_wire.commitment_signature_algorithm,
        commitment_authority_seq: blob_comm_wire.commitment_authority_seq,
        commitment_signer_user_id: blob_comm_wire.commitment_signer_user_id,
        commitment_signer_root_generation: blob_comm_wire.commitment_signer_root_generation,
        commitment_signer_roster_seq: blob_comm_wire.commitment_signer_roster_seq,
        commitment_signer_device_id: blob_comm_wire.commitment_signer_device_id,
        commitment_signature_b64: blob_comm_wire.commitment_signature_b64,
        commitment_pq_signature_b64: blob_comm_wire.commitment_pq_signature_b64,
        updated_at: result.resource.updated_at,
    }))
}

#[allow(clippy::too_many_lines)]
async fn revoke_resource_envelopes_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path((raw_workspace_id, raw_resource_id)): Path<(String, String)>,
    Json(payload): Json<RevokeResourceEnvelopesRequest>,
) -> Result<Json<RevokeResourceEnvelopesResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let resource_id = ResourceId::new(raw_resource_id)?;
    let recipient_user_id = payload.recipient_user_id.map(UserId::new).transpose()?;
    let recipient_device_id = payload.recipient_device_id.map(DeviceId::new).transpose()?;
    if payload.key_version == Some(0) {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            message: "key_version must be >= 1".to_owned(),
        });
    }
    if !payload.revoke_all
        && recipient_user_id.is_none()
        && recipient_device_id.is_none()
        && payload.key_version.is_none()
    {
        return Err(ServerError::BadRequest {
            code: "INVALID_REVOKE_SCOPE",
            message:
                "specify recipient_user_id, recipient_device_id, key_version, or revoke_all=true"
                    .to_owned(),
        });
    }

    let now = state.clock.now();
    let scope = manifest_or_resource_scope(
        &workspace_id,
        &resource_id,
        is_workspace_manifest_resource_id(resource_id.as_str()),
    );
    let caller_device = resolve_required_caller_device(
        &state,
        &claims,
        payload.device_id,
        pop_ref,
        Some(&workspace_id),
        Some(&resource_id),
        "key_revoke",
        client_ip,
        now,
    )
    .await?;

    let resource_tags = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?
        .map_or_else(Vec::new, |r| r.classification_tags);

    let (_, matched_rule_ids) = enforce_policy_allow(
        &state,
        &claims,
        Some(&step_up),
        client_ip,
        Some(&caller_device),
        PolicyAction::KeyRevoke,
        &scope,
        resource_tags,
        now,
    )
    .await?;

    let revoked_envelopes = state
        .key_vault
        .revoke_resource_envelopes(
            &workspace_id,
            &resource_id,
            recipient_user_id.as_ref(),
            recipient_device_id.as_ref(),
            payload.key_version,
            now,
        )
        .await?;

    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "key_revoke",
                "allow",
                "REVOKED",
                json!({
                    "recipient_user_id": recipient_user_id.as_ref().map(UserId::as_str),
                    "recipient_device_id": recipient_device_id.as_ref().map(DeviceId::as_str),
                    "key_version": payload.key_version,
                    "revoke_all": payload.revoke_all,
                    "revoked_envelopes": revoked_envelopes,
                    "wkek_marked_stale": is_manifest && revoked_envelopes >= 1,
                    "matched_rule_ids": matched_rule_ids,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(caller_device.device_id))
            .with_workspace(Some(workspace_id.clone()))
            .with_resource(Some(resource_id.clone())),
        )
        .await?;

    Ok(Json(RevokeResourceEnvelopesResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        revoked_envelopes,
        revoked_at: now,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn ensure_target_in_workspace(
    state: &AppState,
    claims: &SessionClaims,
    caller_device: &DevicePublicKeyRecord,
    workspace_id: &WorkspaceId,
    resource_id: Option<&ResourceId>,
    target_user_id: &UserId,
    client_ip: Option<IpAddr>,
    now: DateTime<Utc>,
) -> Result<(), ServerError> {
    let has_workspace_role = state
        .policy_store
        .list_user_role_assignments(workspace_id, target_user_id)
        .await?
        .iter()
        .any(|assignment| assignment.revoked_at.is_none());
    let target_active = state
        .store
        .find_account_by_id(target_user_id)
        .await?
        .is_some_and(|account| account.status == AccountStatus::Active);

    if has_workspace_role && target_active {
        return Ok(());
    }

    append_denied_audit_event(
        state,
        NewAuditEvent::new(
            now,
            claims.user_id.clone(),
            "key_share",
            "deny",
            "TARGET_NOT_IN_WORKSPACE",
            json!({
                "target_user_id": target_user_id.as_str(),
                "client_ip": client_ip.map(|ip| ip.to_string()),
            }),
        )
        .with_device(Some(caller_device.device_id.clone()))
        .with_workspace(Some(workspace_id.clone()))
        .with_resource(resource_id.cloned()),
    )
    .await?;
    // Return a uniform 404 for nonexistent, inactive, or out-of-workspace
    // users to prevent cross-workspace user/device enumeration.
    Err(ServerError::NotFound(
        "target user not found in workspace".to_owned(),
    ))
}

#[allow(clippy::too_many_lines)]
async fn get_user_device_public_keys_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_user_id): Path<String>,
    Query(query): Query<UserDeviceKeysQuery>,
) -> Result<Json<UserDevicePublicKeysResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let pop_ref = verified_pop.as_ref().map(|Extension(pop)| pop);
    let (limit, offset) = parse_device_pagination(query.limit, query.offset)?;
    let target_user_id = UserId::new(raw_user_id)?;
    let workspace_id = query.workspace_id.map(WorkspaceId::new).transpose()?;
    let resource_id = query.resource_id.map(ResourceId::new).transpose()?;
    let now = state.clock.now();

    let caller_device = resolve_required_caller_device(
        &state,
        &claims,
        query.device_id,
        pop_ref,
        workspace_id.as_ref(),
        resource_id.as_ref(),
        "key_share",
        client_ip,
        now,
    )
    .await?;

    let cross_user_non_admin =
        target_user_id != claims.user_id && claims.role != AccountRole::Admin;

    if let Some(ws_id) = workspace_id {
        let scope = match resource_id.as_ref() {
            Some(res_id) => manifest_or_resource_scope(
                &ws_id,
                res_id,
                is_workspace_manifest_resource_id(res_id.as_str()),
            ),
            None => PolicyScope::Workspace {
                workspace_id: ws_id.clone(),
            },
        };
        let resource_tags = match &resource_id {
            Some(res_id) => state
                .key_vault
                .find_opaque_resource(&ws_id, res_id)
                .await?
                .map_or_else(Vec::new, |r| r.classification_tags),
            None => Vec::new(),
        };
        let _ = enforce_policy_allow(
            &state,
            &claims,
            Some(&step_up),
            client_ip,
            Some(&caller_device),
            PolicyAction::KeyShare,
            &scope,
            resource_tags,
            now,
        )
        .await?;

        if cross_user_non_admin {
            ensure_target_in_workspace(
                &state,
                &claims,
                &caller_device,
                &ws_id,
                resource_id.as_ref(),
                &target_user_id,
                client_ip,
                now,
            )
            .await?;
        }
    } else if cross_user_non_admin {
        return Err(ServerError::BadRequest {
            code: "WORKSPACE_ID_REQUIRED",
            message: "workspace_id query parameter is required to authorize cross-user device public-key lookup".to_owned(),
        });
    }

    let target_account = state
        .store
        .find_account_by_id(&target_user_id)
        .await?
        .ok_or_else(|| ServerError::NotFound("target user account not found".to_owned()))?;
    if target_account.status != AccountStatus::Active {
        return Ok(Json(UserDevicePublicKeysResponse {
            user_id: target_user_id.as_str().to_owned(),
            devices: Vec::new(),
            next_offset: None,
            truncated: None,
            root_identity: None,
            roster_statement: None,
            roster_statements: Vec::new(),
        }));
    }

    let page = state
        .key_vault
        .list_user_devices_paginated(&target_user_id, true, limit, offset)
        .await?;
    let active_devices: Vec<UserDevicePublicKeyItem> = page
        .devices
        .iter()
        .map(UserDevicePublicKeyItem::from)
        .collect();
    let (root_identity, roster_statement, roster_statements) =
        load_user_root_and_roster_metadata(&state, &target_user_id, query.since_roster_seq).await?;

    Ok(Json(UserDevicePublicKeysResponse {
        user_id: target_user_id.as_str().to_owned(),
        devices: active_devices,
        next_offset: page.next_offset,
        truncated: page.has_more.then_some(true),
        root_identity,
        roster_statement,
        roster_statements,
    }))
}

// ---------------------------------------------------------------------------
// ADR-005 Story 3 (GitHub Issue #184) Signed Identity, Roster, Authority &
// WKEK Epoch Commitment Handlers
// ---------------------------------------------------------------------------

fn build_wkek_commitment_submission(
    input: WkekEpochCommitmentInput,
    caller_user_id: &UserId,
    caller_device_id: Option<&DeviceId>,
    require_strict_pq: bool,
    now: DateTime<Utc>,
) -> Result<WkekCommitmentSubmission, ServerError> {
    let commitment = parse_wkek_epoch_commitment_input(input)?;
    let canonical_payload =
        encode_wkek_epoch_commitment_transcript(&commitment).map_err(map_wkek_crypto_err)?;
    let commitment_hash = hash_wkek_epoch_commitment(&commitment).map_err(map_wkek_crypto_err)?;
    Ok(WkekCommitmentSubmission {
        caller_user_id: caller_user_id.clone(),
        caller_device_id: caller_device_id.cloned(),
        commitment,
        canonical_payload,
        commitment_hash,
        require_strict_pq,
        now,
    })
}

async fn register_identity_root_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<RegisterIdentityRootRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    let client_ip = observed_ip.abac_client_ip();
    let now = state.clock.now();

    let (signature_algorithm, pq_signing_pk) = parse_phase1_signing_algorithm_and_pq_pk(
        &payload.signature_algorithm,
        payload.pq_signing_pk_b64.as_deref(),
    )?;
    let root_signing_pk_ed25519 = decode_and_validate_ed25519_b64(&payload.root_public_key_b64)?;
    let genesis_statement = parse_device_roster_statement_input(payload.genesis_statement)?;

    if genesis_statement.user_id != claims.user_id.as_str() {
        return Err(ServerError::Forbidden(
            "genesis device roster statement user_id must match authenticated caller".to_owned(),
        ));
    }
    if genesis_statement.root_generation != 1 || genesis_statement.roster_seq != 1 {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message:
                "genesis device roster statement must have root_generation = 1 and roster_seq = 1"
                    .to_owned(),
        });
    }
    if !ct_eq_slice(&genesis_statement.root_pk, &root_signing_pk_ed25519) {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: "genesis_statement.root_pk_b64 must match root_public_key_b64".to_owned(),
        });
    }

    let canonical_payload =
        encode_device_roster_transcript(&genesis_statement).map_err(map_roster_crypto_err)?;
    let statement_hash =
        hash_device_roster_statement(&genesis_statement).map_err(map_roster_crypto_err)?;

    let res = state
        .key_vault
        .register_account_root_identity(RegisterAccountRootRequest {
            user_id: claims.user_id.clone(),
            signature_algorithm,
            root_signing_pk_ed25519,
            pq_signing_pk,
            genesis_statement,
            canonical_payload,
            statement_hash,
            now,
        })
        .await?;

    let root_dto = AccountRootIdentitySummaryDto::from(&res.root_identity);
    let stmt_dto = DeviceRosterStatementDto::from_record(&res.genesis_statement)?;

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "identity_root_register",
                "allow",
                "REGISTERED",
                json!({
                    "root_generation": res.root_identity.root_generation,
                    "roster_seq": res.genesis_statement.roster_seq,
                    "statement_hash_hex": stmt_dto.statement_hash_hex,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(pop.device.device_id)),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterIdentityRootResponse {
            root_identity: root_dto,
            roster_statement: stmt_dto,
        }),
    ))
}

async fn append_device_roster_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(verified_pop): Extension<VerifiedDevicePop>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<DeviceRosterStatementInput>,
) -> Result<impl IntoResponse, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let now = state.clock.now();
    let statement = parse_device_roster_statement_input(payload)?;
    if statement.user_id != claims.user_id.as_str() {
        return Err(ServerError::Forbidden(
            "device roster statement user_id must match authenticated caller".to_owned(),
        ));
    }

    let canonical_payload =
        encode_device_roster_transcript(&statement).map_err(map_roster_crypto_err)?;
    let statement_hash = hash_device_roster_statement(&statement).map_err(map_roster_crypto_err)?;

    let pending_recovery = if verified_pop.device.status == DeviceKeyStatus::PendingApproval {
        Some(PendingApprovalRecoveryContext {
            caller_device_id: verified_pop.device.device_id.clone(),
            session_id: claims.session_id,
        })
    } else {
        None
    };

    let res = state
        .key_vault
        .append_device_roster_statement(AppendDeviceRosterRequest {
            user_id: claims.user_id.clone(),
            caller_device_id: verified_pop.device.device_id.clone(),
            pending_recovery,
            statement,
            canonical_payload,
            statement_hash,
            now,
        })
        .await?;

    let root_dto = AccountRootIdentitySummaryDto::from(&res.root_identity);
    let stmt_dto = DeviceRosterStatementDto::from_record(&res.statement)?;
    let activated_device_ids: Vec<String> = res
        .activated_device_ids
        .iter()
        .map(|d| d.as_str().to_owned())
        .collect();
    let revoked_device_ids: Vec<String> = res
        .revoked_device_ids
        .iter()
        .map(|d| d.as_str().to_owned())
        .collect();
    let affected_stale_workspace_ids: Vec<String> = res
        .affected_stale_workspace_ids
        .iter()
        .map(|ws| ws.as_str().to_owned())
        .collect();
    let session_bound_device_id = res
        .session_bound_device_id
        .as_ref()
        .map(|d| d.as_str().to_owned());

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "identity_roster_append",
                "allow",
                "APPENDED",
                json!({
                    "root_generation": res.statement.root_generation,
                    "roster_seq": res.statement.roster_seq,
                    "statement_hash_hex": stmt_dto.statement_hash_hex,
                    "activated_device_ids": activated_device_ids,
                    "revoked_device_ids": revoked_device_ids,
                    "revoked_sessions": res.revoked_sessions,
                    "revoked_envelopes": res.revoked_envelopes,
                    "affected_stale_workspace_ids": affected_stale_workspace_ids,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(verified_pop.device.device_id)),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(AppendDeviceRosterResponse {
            root_identity: root_dto,
            roster_statement: stmt_dto,
            activated_device_ids,
            revoked_device_ids,
            revoked_sessions: res.revoked_sessions,
            revoked_envelopes: res.revoked_envelopes,
            affected_stale_workspace_ids,
            session_bound_device_id,
        }),
    ))
}

async fn admin_reset_identity_root_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Json(payload): Json<ResetIdentityRootRequest>,
) -> Result<Json<ResetIdentityRootResponse>, ServerError> {
    let client_ip = observed_ip.abac_client_ip();
    let now = state.clock.now();
    let target_user_id = UserId::new(payload.user_id)?;
    let (signature_algorithm, new_pq_signing_pk) = parse_phase1_signing_algorithm_and_pq_pk(
        &payload.signature_algorithm,
        payload.new_pq_signing_pk_b64.as_deref(),
    )?;
    let new_root_signing_pk_ed25519 =
        decode_and_validate_ed25519_b64(&payload.new_root_public_key_b64)?;

    let res = state
        .key_vault
        .reset_account_root_identity(ResetAccountRootRequest {
            user_id: target_user_id.clone(),
            signature_algorithm,
            new_root_signing_pk_ed25519,
            new_pq_signing_pk,
            now,
        })
        .await?;

    let root_dto = AccountRootIdentitySummaryDto::from(&res.root_identity);
    let affected_stale_workspace_ids: Vec<String> = res
        .affected_stale_workspace_ids
        .iter()
        .map(|ws| ws.as_str().to_owned())
        .collect();

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "identity_root_reset",
                "allow",
                "RESET",
                json!({
                    "target_user_id": target_user_id.as_str(),
                    "new_root_generation": res.root_identity.root_generation,
                    "revoked_devices": res.revoked_devices,
                    "revoked_sessions": res.revoked_sessions,
                    "revoked_envelopes": res.revoked_envelopes,
                    "affected_stale_workspace_ids": affected_stale_workspace_ids,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(verified_pop.map(|Extension(pop)| pop.device.device_id)),
        )
        .await?;

    Ok(Json(ResetIdentityRootResponse {
        root_identity: root_dto,
        revoked_devices: res.revoked_devices,
        revoked_sessions: res.revoked_sessions,
        revoked_envelopes: res.revoked_envelopes,
        affected_stale_workspace_ids,
    }))
}

async fn get_workspace_authority_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<WorkspaceAuthorityQuery>,
) -> Result<Json<WorkspaceAuthorityChainResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    if claims.role != AccountRole::Admin
        && !user_has_active_workspace_role(&state, &workspace_id, &claims.user_id).await?
    {
        return Err(ServerError::Forbidden(
            "active workspace membership or global admin role is required to inspect workspace authority"
                .to_owned(),
        ));
    }

    let since = query.since_authority_seq.unwrap_or(0);
    let _ = crate::signed_rosters::u64_to_pg_i64(since, "since_authority_seq")?;
    let all_records = state
        .policy_store
        .list_workspace_authority_statements(&workspace_id, None)
        .await?;
    let latest_authority_seq = all_records.last().map_or(0, |r| r.authority_seq);
    let genesis_wk_version = all_records.first().map(|r| r.genesis_wk_version);

    let mut statements = Vec::new();
    for rec in &all_records {
        if rec.authority_seq > since {
            statements.push(WorkspaceAuthorityStatementDto::from_record(rec)?);
        }
    }

    Ok(Json(WorkspaceAuthorityChainResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        latest_authority_seq,
        genesis_wk_version,
        statements,
    }))
}

#[allow(clippy::too_many_lines)]
async fn append_workspace_authority_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<WorkspaceAuthorityStatementInput>,
) -> Result<impl IntoResponse, ServerError> {
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    let client_ip = observed_ip.abac_client_ip();
    let pop_device = Some(&pop.device);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();

    let statement = parse_workspace_authority_statement_input(payload)?;
    if statement.workspace_id != workspace_id.as_str() {
        return Err(ServerError::BadRequest {
            code: "WORKSPACE_AUTHORITY_INVALID",
            message: "statement workspace_id must match path workspace_id".to_owned(),
        });
    }
    if statement.signer_user_id != actor.user_id.as_str() {
        return Err(ServerError::Forbidden(
            "statement signer_user_id must match authenticated caller".to_owned(),
        ));
    }

    // If active workspace-level roles already exist, enforce `PolicyAction::WorkspaceManage`
    // (including ABAC deny/allow rules and device posture) BEFORE mutating authority, AND if any
    // active workspace-level member is being removed, enforce `PolicyAction::KeyRevoke` at both
    // workspace scope and every affected non-manifest resource scope (full parity with
    // `delete_role_assignment_handler`).
    let existing_active_roles = state
        .policy_store
        .list_role_assignments(&workspace_id, false)
        .await?;
    let active_ws_member_ids: std::collections::BTreeSet<UserId> = existing_active_roles
        .iter()
        .filter(|r| r.resource_id.is_none() && r.revoked_at.is_none())
        .map(|r| r.user_id.clone())
        .collect();
    if !active_ws_member_ids.is_empty() {
        let _ = enforce_policy_allow(
            &state,
            &actor,
            Some(&step_up),
            client_ip,
            pop_device,
            PolicyAction::WorkspaceManage,
            &PolicyScope::Workspace {
                workspace_id: workspace_id.clone(),
            },
            Vec::new(),
            now,
        )
        .await?;

        let new_member_ids: std::collections::HashSet<&str> = statement
            .members
            .iter()
            .map(|m| m.user_id.as_str())
            .collect();
        let removed_members: Vec<UserId> = active_ws_member_ids
            .into_iter()
            .filter(|uid| !new_member_ids.contains(uid.as_str()))
            .collect();
        if !removed_members.is_empty() {
            let _ = enforce_policy_allow(
                &state,
                &actor,
                Some(&step_up),
                client_ip,
                pop_device,
                PolicyAction::KeyRevoke,
                &PolicyScope::Workspace {
                    workspace_id: workspace_id.clone(),
                },
                Vec::new(),
                now,
            )
            .await?;

            let mut affected_resources: std::collections::BTreeSet<ResourceId> =
                std::collections::BTreeSet::new();
            let removed_set: std::collections::HashSet<&str> =
                removed_members.iter().map(UserId::as_str).collect();
            for assignment in &existing_active_roles {
                if assignment.revoked_at.is_none()
                    && removed_set.contains(assignment.user_id.as_str())
                    && let Some(res_id) = assignment.resource_id.as_ref()
                    && !is_workspace_manifest_resource_id(res_id.as_str())
                {
                    affected_resources.insert(res_id.clone());
                }
            }
            for removed_uid in &removed_members {
                for res_id in state
                    .key_vault
                    .list_active_envelope_resources_for_user(&workspace_id, removed_uid)
                    .await?
                {
                    if !is_workspace_manifest_resource_id(res_id.as_str()) {
                        affected_resources.insert(res_id);
                    }
                }
            }
            for res_id in affected_resources {
                let tags = state
                    .key_vault
                    .find_opaque_resource(&workspace_id, &res_id)
                    .await?
                    .map_or_else(Vec::new, |r| r.classification_tags);
                let _ = enforce_policy_allow(
                    &state,
                    &actor,
                    Some(&step_up),
                    client_ip,
                    pop_device,
                    PolicyAction::KeyRevoke,
                    &PolicyScope::Resource {
                        workspace_id: workspace_id.clone(),
                        resource_id: res_id,
                    },
                    tags,
                    now,
                )
                .await?;
            }
        }
    }

    let canonical_payload =
        encode_workspace_authority_transcript(&statement).map_err(map_authority_crypto_err)?;
    let statement_hash =
        hash_workspace_authority_statement(&statement).map_err(map_authority_crypto_err)?;

    let res = state
        .policy_store
        .append_workspace_authority_statement(AppendWorkspaceAuthorityRequest {
            workspace_id: workspace_id.clone(),
            caller_user_id: actor.user_id.clone(),
            statement,
            canonical_payload,
            statement_hash,
            now,
        })
        .await?;

    let stmt_dto = WorkspaceAuthorityStatementDto::from_record(&res.statement)?;
    let removed_user_ids: Vec<String> = res
        .removed_user_ids
        .iter()
        .map(|u| u.as_str().to_owned())
        .collect();
    let affected_stale_workspace_ids: Vec<String> = res
        .affected_stale_workspace_ids
        .iter()
        .map(|ws| ws.as_str().to_owned())
        .collect();

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "workspace_authority_append",
                "allow",
                "APPENDED",
                json!({
                    "authority_seq": res.statement.authority_seq,
                    "genesis_wk_version": res.statement.genesis_wk_version,
                    "authority_statement_hash_hex": stmt_dto.authority_statement_hash_hex,
                    "removed_user_ids": removed_user_ids,
                    "revoked_envelopes": res.revoked_envelopes,
                    "wkek_marked_stale": res.wkek_marked_stale,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(pop.device.device_id.clone()))
            .with_workspace(Some(workspace_id)),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(AppendWorkspaceAuthorityResponse {
            statement: stmt_dto,
            removed_user_ids,
            revoked_envelopes: res.revoked_envelopes,
            wkek_marked_stale: res.wkek_marked_stale,
            affected_stale_workspace_ids,
        }),
    ))
}

async fn get_wkek_commitment_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<WkekCommitmentQuery>,
) -> Result<Json<WkekEpochCommitmentDto>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    if query.wk_version == Some(0) {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            message: "wk_version must be >= 1".to_owned(),
        });
    }
    if !user_has_active_workspace_role(&state, &workspace_id, &claims.user_id).await? {
        return Err(ServerError::Forbidden(
            "active workspace membership is required to inspect WKEK epoch commitments".to_owned(),
        ));
    }

    let record = state
        .key_vault
        .find_wkek_epoch_commitment(&workspace_id, query.wk_version)
        .await?
        .ok_or_else(|| ServerError::NotFound("WKEK epoch commitment not found".to_owned()))?;

    Ok(Json(WkekEpochCommitmentDto::from_record(&record)?))
}

async fn publish_wkek_commitment_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<WkekEpochCommitmentInput>,
) -> Result<impl IntoResponse, ServerError> {
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    let client_ip = observed_ip.abac_client_ip();
    let pop_device = Some(&pop.device);
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();

    let _ = enforce_policy_allow(
        &state,
        &actor,
        Some(&step_up),
        client_ip,
        pop_device,
        PolicyAction::KeyRotate,
        &PolicyScope::Workspace {
            workspace_id: workspace_id.clone(),
        },
        Vec::new(),
        now,
    )
    .await?;

    let submission = build_wkek_commitment_submission(
        payload,
        &actor.user_id,
        Some(&pop.device.device_id),
        state.config.require_pq_hybrid_kem,
        now,
    )?;

    let persisted = state
        .key_vault
        .store_wkek_epoch_commitment(&workspace_id, submission)
        .await?;
    let dto = WkekEpochCommitmentDto::from_record(&persisted)?;

    state
        .record_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "wkek_commitment_publish",
                "allow",
                "PUBLISHED",
                json!({
                    "wk_version": persisted.wk_version,
                    "authority_seq": persisted.authority_seq,
                    "wrap_posture": persisted.wrap_posture.as_str(),
                    "commitment_hash_hex": dto.commitment_hash_hex,
                    "client_ip": client_ip.map(|ip| ip.to_string()),
                }),
            )
            .with_device(Some(pop.device.device_id.clone()))
            .with_workspace(Some(workspace_id)),
        )
        .await?;

    Ok((StatusCode::CREATED, Json(dto)))
}

async fn get_historical_signer_roster_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Path((raw_workspace_id, raw_user_id)): Path<(String, String)>,
    Query(query): Query<HistoricalSignerRosterQuery>,
) -> Result<Json<HistoricalSignerRosterResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let target_user_id = UserId::new(raw_user_id)?;

    if query.root_generation == Some(0) {
        return Err(ServerError::BadRequest {
            code: "INVALID_QUERY",
            message: "root_generation must be >= 1".to_owned(),
        });
    }
    if query.since_roster_seq.is_some() && query.root_generation.is_none() {
        return Err(ServerError::BadRequest {
            code: "INVALID_QUERY",
            message: "since_roster_seq requires root_generation query parameter".to_owned(),
        });
    }

    // ADR-005 §3.2.3 Anti-Oracle Gate: return a uniform `403 FORBIDDEN` (never 404)
    // whenever caller is not an active workspace member OR target user never appeared in
    // `WorkspaceAuthorityStatement[1..N]` for `workspace_id`.
    let caller_is_member =
        user_has_active_workspace_role(&state, &workspace_id, &claims.user_id).await?;
    if !caller_is_member {
        return Err(ServerError::Forbidden("access denied".to_owned()));
    }
    let target_in_history = state
        .policy_store
        .user_appeared_in_workspace_authority_history(&workspace_id, &target_user_id)
        .await?;
    if !target_in_history {
        return Err(ServerError::Forbidden("access denied".to_owned()));
    }

    let records = state
        .key_vault
        .list_device_roster_statements(
            &target_user_id,
            query.root_generation,
            query.since_roster_seq,
        )
        .await?;
    let mut statements = Vec::with_capacity(records.len());
    for rec in &records {
        statements.push(DeviceRosterStatementDto::from_record(rec)?);
    }

    Ok(Json(HistoricalSignerRosterResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        user_id: target_user_id.as_str().to_owned(),
        statements,
    }))
}

// ---------------------------------------------------------------------------
// Zero-Knowledge Advisory Document Edit Leases (Story #194)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcquireEditLeaseRequest {
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseEditLeaseQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListWorkspaceEditLeasesQuery {
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Serialize)]
struct DocumentEditLeaseResponse {
    acquired: bool,
    workspace_id: String,
    resource_id: String,
    holder_user_id: String,
    is_self: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_token: Option<String>,
    acquired_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for DocumentEditLeaseResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentEditLeaseResponse")
            .field("acquired", &self.acquired)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("holder_user_id", &self.holder_user_id)
            .field("is_self", &self.is_self)
            .field(
                "lease_token",
                &self.lease_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("acquired_at", &self.acquired_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Serialize)]
struct ReleaseEditLeaseResponse {
    released: bool,
    forced: bool,
    workspace_id: String,
    resource_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_holder_user_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct WorkspaceEditLeaseEntry {
    resource_id: String,
    holder_user_id: String,
    is_self: bool,
    acquired_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct GetEditLeaseResponse {
    workspace_id: String,
    resource_id: String,
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease: Option<WorkspaceEditLeaseEntry>,
}

#[derive(Debug, Serialize)]
struct WorkspaceEditLeasesResponse {
    workspace_id: String,
    leases: Vec<WorkspaceEditLeaseEntry>,
    truncated: bool,
}

fn enforce_edit_lease_rate_limit(
    state: &AppState,
    user_id: &UserId,
    device_id: &DeviceId,
) -> Result<(), ServerError> {
    let key = EditLeaseRateLimitKey {
        user_id: user_id.as_str().to_owned(),
        device_id: device_id.as_str().to_owned(),
    };
    state
        .edit_lease_rate_limiter
        .check_and_record(key, state.clock.now())
        .map_err(|retry_after_secs| ServerError::TooManyRequests {
            code: "EDIT_LEASE_RATE_LIMITED",
            message: "too many edit-lease requests for this device; retry later".to_owned(),
            retry_after_secs,
        })
}

fn reject_manifest_edit_lease_resource(resource_id: &ResourceId) -> Result<(), ServerError> {
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(ServerError::BadRequest {
            code: "RESERVED_MANIFEST_RESOURCE_ID",
            message: "workspace manifest resources cannot hold document edit leases".to_owned(),
        });
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn acquire_edit_lease_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path((raw_workspace_id, raw_resource_id)): Path<(String, String)>,
    body: Body,
) -> Result<Json<DocumentEditLeaseResponse>, ServerError> {
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    enforce_edit_lease_rate_limit(&state, &claims.user_id, &pop.device.device_id)?;

    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let resource_id = ResourceId::new(raw_resource_id)?;
    reject_manifest_edit_lease_resource(&resource_id)?;

    let body_bytes = axum::body::to_bytes(body, MAX_EDIT_LEASE_BODY_BYTES)
        .await
        .map_err(|err| {
            ServerError::PayloadTooLarge(format!(
                "edit-lease request body exceeded maximum allowed size of {MAX_EDIT_LEASE_BODY_BYTES} bytes: {err}"
            ))
        })?;
    let payload: AcquireEditLeaseRequest = if body_bytes.iter().all(u8::is_ascii_whitespace) {
        AcquireEditLeaseRequest::default()
    } else {
        serde_json::from_slice(&body_bytes).map_err(|_| ServerError::BadRequest {
            code: "INVALID_REQUEST",
            message: "invalid edit-lease request payload".to_owned(),
        })?
    };

    let ttl_secs = payload.ttl_secs.unwrap_or(DEFAULT_EDIT_LEASE_TTL_SECS);
    if !(MIN_EDIT_LEASE_TTL_SECS..=MAX_EDIT_LEASE_TTL_SECS).contains(&ttl_secs) {
        return Err(ServerError::BadRequest {
            code: "INVALID_EDIT_LEASE_TTL",
            message: format!(
                "ttl_secs must be between {MIN_EDIT_LEASE_TTL_SECS} and {MAX_EDIT_LEASE_TTL_SECS} seconds"
            ),
        });
    }

    let now = state.clock.now();
    let client_ip = observed_ip.abac_client_ip();
    let maybe_resource = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?;
    let resource_tags = maybe_resource
        .as_ref()
        .map(|r| r.classification_tags.clone())
        .unwrap_or_default();
    let scope = PolicyScope::Resource {
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
    };

    // Enforce 403-before-404 (zero existence oracle).
    let _ = enforce_policy_allow(
        &state,
        &claims,
        None,
        client_ip,
        Some(&pop.device),
        PolicyAction::KeyUnwrapEdit,
        &scope,
        resource_tags,
        now,
    )
    .await?;

    if maybe_resource.is_none() {
        return Err(ServerError::NotFound(
            "opaque resource not found".to_owned(),
        ));
    }

    let result = match state
        .key_vault
        .acquire_edit_lease(
            &workspace_id,
            &resource_id,
            &claims.user_id,
            &pop.device.device_id,
            claims.session_id,
            ttl_secs,
            now,
        )
        .await
    {
        Ok(result) => result,
        Err(ServerError::PolicyDenied { code, .. }) => {
            return Err(audit_policy_denial(
                &state,
                &claims,
                Some(&pop.device),
                &scope,
                PolicyAction::KeyUnwrapEdit,
                code,
                &[],
                client_ip,
                now,
            )
            .await?);
        }
        Err(err) => return Err(err),
    };

    let is_self =
        result.holder_user_id == claims.user_id && result.holder_device_id == pop.device.device_id;
    let lease_token = if result.acquired {
        result
            .lease_token
            .as_ref()
            .map(|token| token.expose_secret().to_owned())
    } else {
        None
    };

    Ok(Json(DocumentEditLeaseResponse {
        acquired: result.acquired,
        workspace_id: result.workspace_id.as_str().to_owned(),
        resource_id: result.resource_id.as_str().to_owned(),
        holder_user_id: result.holder_user_id.as_str().to_owned(),
        is_self,
        lease_token,
        acquired_at: result.acquired_at,
        expires_at: result.expires_at,
    }))
}

#[allow(clippy::too_many_lines)]
async fn release_edit_lease_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    headers: HeaderMap,
    Path((raw_workspace_id, raw_resource_id)): Path<(String, String)>,
    query: Result<Query<ReleaseEditLeaseQuery>, QueryRejection>,
) -> Result<Json<ReleaseEditLeaseResponse>, ServerError> {
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    enforce_edit_lease_rate_limit(&state, &claims.user_id, &pop.device.device_id)?;

    let Query(query) = query.map_err(|_| ServerError::BadRequest {
        code: "INVALID_QUERY",
        message: "invalid query parameters; expected optional force=true|false".to_owned(),
    })?;

    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let resource_id = ResourceId::new(raw_resource_id)?;
    reject_manifest_edit_lease_resource(&resource_id)?;

    let now = state.clock.now();
    let client_ip = observed_ip.abac_client_ip();
    let maybe_resource = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?;
    let resource_tags = maybe_resource
        .as_ref()
        .map(|r| r.classification_tags.clone())
        .unwrap_or_default();
    let scope = PolicyScope::Resource {
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
    };

    let step_up_assertion_id = if query.force {
        // Force-release requires fresh TOTP step-up MFA + active workspace-level Owner|Admin
        // role satisfying ABAC `WorkspaceManage` (NO non-member Global Admin bypass, NO resource-only Admin).
        let step_up = validate_inline_totp_step_up(&state, &claims, &headers).await?;
        let policy_inputs = load_request_policy_inputs(
            &state,
            &claims,
            Some(&step_up),
            client_ip,
            Some(&pop.device),
            &scope,
            resource_tags,
            now,
        )
        .await?;
        let decision = evaluate_policy(
            &policy_inputs.principal,
            &policy_inputs.context,
            PolicyAction::WorkspaceManage,
            &scope,
            &policy_inputs.role_assignments,
            &policy_inputs.abac_rules,
        );
        let matched_rule_ids = match decision {
            PolicyDecision::Deny {
                reason,
                matched_rule_ids,
            } => {
                return Err(audit_policy_denial(
                    &state,
                    &claims,
                    Some(&pop.device),
                    &scope,
                    PolicyAction::WorkspaceManage,
                    reason,
                    &matched_rule_ids,
                    client_ip,
                    now,
                )
                .await?);
            }
            PolicyDecision::Allow {
                matched_rule_ids, ..
            } => matched_rule_ids,
        };
        let has_active_ws_owner_or_admin = policy_inputs.role_assignments.iter().any(|r| {
            r.resource_id.is_none()
                && r.revoked_at.is_none()
                && matches!(r.role, WorkspaceRole::Owner | WorkspaceRole::Admin)
        });
        if !has_active_ws_owner_or_admin {
            return Err(audit_policy_denial(
                &state,
                &claims,
                Some(&pop.device),
                &scope,
                PolicyAction::WorkspaceManage,
                "ROLE_INSUFFICIENT",
                &matched_rule_ids,
                client_ip,
                now,
            )
            .await?);
        }
        Some(step_up.assertion_id)
    } else {
        let _ = enforce_policy_allow(
            &state,
            &claims,
            None,
            client_ip,
            Some(&pop.device),
            PolicyAction::KeyUnwrapEdit,
            &scope,
            resource_tags,
            now,
        )
        .await?;
        None
    };

    // Enforce 403-before-404 (zero existence oracle).
    if maybe_resource.is_none() {
        return Err(ServerError::NotFound(
            "opaque resource not found".to_owned(),
        ));
    }

    let release_action = if query.force {
        PolicyAction::WorkspaceManage
    } else {
        PolicyAction::KeyUnwrapEdit
    };
    let release = match state
        .key_vault
        .release_edit_lease(
            &workspace_id,
            &resource_id,
            &claims.user_id,
            &pop.device.device_id,
            claims.session_id,
            query.force,
            step_up_assertion_id,
            now,
        )
        .await
    {
        Ok(release) => release,
        Err(ServerError::PolicyDenied { code, .. }) => {
            return Err(audit_policy_denial(
                &state,
                &claims,
                Some(&pop.device),
                &scope,
                release_action,
                code,
                &[],
                client_ip,
                now,
            )
            .await?);
        }
        Err(err) => return Err(err),
    };

    if query.force {
        state
            .record_audit_event(
                NewAuditEvent::new(
                    now,
                    claims.user_id.clone(),
                    "edit_lease.force_release",
                    "allow",
                    if release.released {
                        "FORCE_RELEASED"
                    } else {
                        "NO_ACTIVE_LEASE"
                    },
                    json!({
                        "released": release.released,
                        "previous_holder_user_id": release
                            .previous_holder_user_id
                            .as_ref()
                            .map(UserId::as_str),
                        "client_ip": client_ip.map(|ip| ip.to_string()),
                    }),
                )
                .with_device(Some(pop.device.device_id.clone()))
                .with_workspace(Some(workspace_id.clone()))
                .with_resource(Some(resource_id.clone())),
            )
            .await?;
    }

    Ok(Json(ReleaseEditLeaseResponse {
        released: release.released,
        forced: query.force,
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        previous_holder_user_id: release
            .previous_holder_user_id
            .map(|uid| uid.as_str().to_owned()),
    }))
}

async fn get_edit_lease_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path((raw_workspace_id, raw_resource_id)): Path<(String, String)>,
) -> Result<Json<GetEditLeaseResponse>, ServerError> {
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    enforce_edit_lease_rate_limit(&state, &claims.user_id, &pop.device.device_id)?;

    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let resource_id = ResourceId::new(raw_resource_id)?;
    reject_manifest_edit_lease_resource(&resource_id)?;

    let now = state.clock.now();
    let client_ip = observed_ip.abac_client_ip();
    let maybe_resource = state
        .key_vault
        .find_opaque_resource(&workspace_id, &resource_id)
        .await?;
    let resource_tags = maybe_resource
        .as_ref()
        .map(|r| r.classification_tags.clone())
        .unwrap_or_default();
    let scope = PolicyScope::Resource {
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
    };

    // Enforce 403-before-404 (zero existence oracle).
    let _ = enforce_policy_allow(
        &state,
        &claims,
        None,
        client_ip,
        Some(&pop.device),
        PolicyAction::KeyUnwrapRead,
        &scope,
        resource_tags,
        now,
    )
    .await?;

    if maybe_resource.is_none() {
        return Err(ServerError::NotFound(
            "opaque resource not found".to_owned(),
        ));
    }

    let lease = state
        .key_vault
        .get_edit_lease(&workspace_id, &resource_id, now)
        .await?
        .map(|view| WorkspaceEditLeaseEntry {
            resource_id: view.resource_id.as_str().to_owned(),
            holder_user_id: view.holder_user_id.as_str().to_owned(),
            is_self: view.holder_user_id == claims.user_id
                && view.holder_device_id == pop.device.device_id,
            acquired_at: view.acquired_at,
            expires_at: view.expires_at,
        });

    Ok(Json(GetEditLeaseResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        active: lease.is_some(),
        lease,
    }))
}

#[allow(clippy::too_many_lines)]
async fn list_workspace_edit_leases_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    verified_pop: Option<Extension<VerifiedDevicePop>>,
    observed_ip: ObservedClientIp,
    Path(raw_workspace_id): Path<String>,
    query: Result<Query<ListWorkspaceEditLeasesQuery>, QueryRejection>,
) -> Result<Json<WorkspaceEditLeasesResponse>, ServerError> {
    let pop = verified_pop.ok_or(ServerError::DpopProofMissing)?.0;
    enforce_edit_lease_rate_limit(&state, &claims.user_id, &pop.device.device_id)?;

    let Query(query) = query.map_err(|_| ServerError::BadRequest {
        code: "INVALID_QUERY",
        message: "invalid query parameters; expected optional limit (1..=500)".to_owned(),
    })?;
    let limit = query.limit.unwrap_or(DEFAULT_EDIT_LEASE_LIST_LIMIT);
    if limit == 0 || limit > MAX_EDIT_LEASE_LIST_LIMIT {
        return Err(ServerError::BadRequest {
            code: "INVALID_PAGINATION",
            message: format!("limit must be between 1 and {MAX_EDIT_LEASE_LIST_LIMIT}"),
        });
    }

    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();
    let client_ip = observed_ip.abac_client_ip();
    let scope = PolicyScope::Workspace {
        workspace_id: workspace_id.clone(),
    };

    let policy_inputs = load_request_policy_inputs(
        &state,
        &claims,
        None,
        client_ip,
        Some(&pop.device),
        &scope,
        Vec::new(),
        now,
    )
    .await?;
    let ws_decision = evaluate_policy(
        &policy_inputs.principal,
        &policy_inputs.context,
        PolicyAction::WorkspaceRead,
        &scope,
        &policy_inputs.role_assignments,
        &policy_inputs.abac_rules,
    );
    if let PolicyDecision::Deny {
        reason,
        matched_rule_ids,
    } = ws_decision
    {
        return Err(audit_policy_denial(
            &state,
            &claims,
            Some(&pop.device),
            &scope,
            PolicyAction::WorkspaceRead,
            reason,
            &matched_rule_ids,
            client_ip,
            now,
        )
        .await?);
    }

    // M-3: When the workspace has any active resource-scoped, tag-conditioned, or
    // action/scope-specific ABAC rule, evaluate resource-level `KeyUnwrapRead` against
    // each lease's `classification_tags` (matching single-resource `GET .../edit-lease`)
    // so denied resources never leak presence in Hub listings.
    let has_tag_conditioned_rule = policy_inputs
        .abac_rules
        .iter()
        .any(|r| r.enabled && r.condition.references_resource_tags());
    let needs_resource_abac_filter = has_tag_conditioned_rule
        || policy_inputs.abac_rules.iter().any(|r| {
            r.enabled
                && (r.resource_id.is_some() || r.condition.references_resource_scope_or_action())
        });

    let (leases, truncated) = if needs_resource_abac_filter {
        let page = state
            .key_vault
            .list_workspace_edit_leases(&workspace_id, MAX_EDIT_LEASE_LIST_LIMIT, now)
            .await?;
        let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut allowed_leases = Vec::with_capacity(limit_usize.min(page.leases.len()));
        let mut truncated = false;
        let mut res_ctx = policy_inputs.context.clone();
        for view in page.leases {
            res_ctx.resource_tags = if has_tag_conditioned_rule {
                let Some(resource) = state
                    .key_vault
                    .find_opaque_resource(&workspace_id, &view.resource_id)
                    .await?
                else {
                    continue;
                };
                resource.classification_tags
            } else {
                Vec::new()
            };
            let res_scope = PolicyScope::Resource {
                workspace_id: workspace_id.clone(),
                resource_id: view.resource_id.clone(),
            };
            let res_decision = evaluate_policy(
                &policy_inputs.principal,
                &res_ctx,
                PolicyAction::KeyUnwrapRead,
                &res_scope,
                &policy_inputs.role_assignments,
                &policy_inputs.abac_rules,
            );
            if matches!(res_decision, PolicyDecision::Allow { .. }) {
                if allowed_leases.len() >= limit_usize {
                    truncated = true;
                    break;
                }
                allowed_leases.push(WorkspaceEditLeaseEntry {
                    resource_id: view.resource_id.as_str().to_owned(),
                    holder_user_id: view.holder_user_id.as_str().to_owned(),
                    is_self: view.holder_user_id == claims.user_id
                        && view.holder_device_id == pop.device.device_id,
                    acquired_at: view.acquired_at,
                    expires_at: view.expires_at,
                });
            }
        }
        (allowed_leases, truncated || page.truncated)
    } else {
        let page = state
            .key_vault
            .list_workspace_edit_leases(&workspace_id, limit, now)
            .await?;
        let leases = page
            .leases
            .into_iter()
            .map(|view| WorkspaceEditLeaseEntry {
                resource_id: view.resource_id.as_str().to_owned(),
                holder_user_id: view.holder_user_id.as_str().to_owned(),
                is_self: view.holder_user_id == claims.user_id
                    && view.holder_device_id == pop.device.device_id,
                acquired_at: view.acquired_at,
                expires_at: view.expires_at,
            })
            .collect();
        (leases, page.truncated)
    };

    Ok(Json(WorkspaceEditLeasesResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        leases,
        truncated,
    }))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::HeaderMap;

    use super::*;

    #[test]
    fn extract_client_ip_enforces_trusted_proxies_and_blocks_xff_and_x_real_ip_spoofing() {
        let loopback_peer = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let untrusted_peer = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        let loopback_only = vec!["127.0.0.1/32".parse::<IpCidr>().unwrap()];
        let multi_hop_proxies = vec![
            "127.0.0.1/32".parse::<IpCidr>().unwrap(),
            "10.0.0.0/8".parse::<IpCidr>().unwrap(),
        ];

        // 1. Behind trusted TLS proxy: attacker prepends spoofed 10.0.0.1 to X-Forwarded-For;
        //    trusted proxy appends real external IP 198.51.100.77 on the right.
        let mut xff_headers = HeaderMap::new();
        xff_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 198.51.100.77"),
        );
        assert_eq!(
            extract_client_ip(&xff_headers, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        // 2. When behind_tls_proxy is false, ALL forwarding headers are completely ignored.
        assert_eq!(
            extract_client_ip(&xff_headers, loopback_peer, false, &loopback_only),
            loopback_peer
        );

        // 3. Untrusted direct peer sending X-Forwarded-For and X-Real-IP: headers MUST be ignored.
        let mut untrusted_headers = xff_headers.clone();
        untrusted_headers.insert("x-real-ip", HeaderValue::from_static("10.0.0.42"));
        assert_eq!(
            extract_client_ip(&untrusted_headers, untrusted_peer, true, &loopback_only),
            untrusted_peer
        );

        // 4. Missing socket peer_ip (`None`) MUST ignore all forwarding headers even behind proxy.
        assert_eq!(
            extract_client_ip(&untrusted_headers, None, true, &loopback_only),
            None
        );

        // 5. Spoofed X-Real-IP alongside proxy-appended X-Forwarded-For: X-Forwarded-For wins,
        //    preventing callers from forging X-Real-IP behind proxies that append XFF.
        assert_eq!(
            extract_client_ip(&untrusted_headers, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        // 6. Legitimate solo X-Real-IP (when X-Forwarded-For is absent) from trusted proxy works.
        let mut solo_real_ip = HeaderMap::new();
        solo_real_ip.insert("x-real-ip", HeaderValue::from_static("203.0.113.42"));
        assert_eq!(
            extract_client_ip(&solo_real_ip, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)))
        );

        // 7. Duplicate X-Real-IP headers from trusted proxy fail closed to None (never peer_ip).
        let mut dup_real_ip = HeaderMap::new();
        dup_real_ip.append("x-real-ip", HeaderValue::from_static("10.0.0.42"));
        dup_real_ip.append("x-real-ip", HeaderValue::from_static("198.51.100.77"));
        assert_eq!(
            extract_client_ip(&dup_real_ip, loopback_peer, true, &loopback_only),
            None
        );

        // 8. Multi-hop trusted proxy chain: skips trusted internal hops (10.0.0.2) right-to-left
        //    and returns rightmost untrusted client IP (198.51.100.77), ignoring spoofed leftmost 10.1.1.1.
        let mut multi_hop = HeaderMap::new();
        multi_hop.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.1.1.1, 198.51.100.77, 10.0.0.2"),
        );
        assert_eq!(
            extract_client_ip(&multi_hop, loopback_peer, true, &multi_hop_proxies),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        // 9. Multiple separate X-Forwarded-For headers (header-splitting attack):
        //    attacker sends header 1 (`10.0.0.1`), proxy appends header 2 (`198.51.100.77`).
        let mut split_xff = HeaderMap::new();
        split_xff.append("x-forwarded-for", HeaderValue::from_static("10.0.0.1"));
        split_xff.append("x-forwarded-for", HeaderValue::from_static("198.51.100.77"));
        assert_eq!(
            extract_client_ip(&split_xff, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        // 10. All hops trusted proxies -> returns leftmost valid hop.
        let mut all_trusted = HeaderMap::new();
        all_trusted.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.1.2.3, 10.0.0.2"),
        );
        assert_eq!(
            extract_client_ip(&all_trusted, loopback_peer, true, &multi_hop_proxies),
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
        );

        // 11. Malformed rightmost XFF entry fails closed to None (never skips to attacker left
        //     entry and never escalates to the trusted reverse proxy's internal IP).
        let mut bad_right_xff = HeaderMap::new();
        bad_right_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, not-an-ip"),
        );
        assert_eq!(
            extract_client_ip(&bad_right_xff, loopback_peer, true, &loopback_only),
            None
        );
    }

    #[test]
    fn extract_client_ip_handles_obs_text_and_malformed_headers() {
        let loopback_peer = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let loopback_only = vec!["127.0.0.1/32".parse::<IpCidr>().unwrap()];

        // 1. Invalid / empty / non-UTF-8 rightmost forwarding headers fail closed to None.
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert("x-real-ip", HeaderValue::from_static("not-an-ip"));
        bad_headers.insert("x-forwarded-for", HeaderValue::from_static("also-bad"));
        assert_eq!(
            extract_client_ip(&bad_headers, loopback_peer, true, &loopback_only),
            None
        );

        let mut empty_xff = HeaderMap::new();
        empty_xff.insert("x-forwarded-for", HeaderValue::from_static(""));
        assert_eq!(
            extract_client_ip(&empty_xff, loopback_peer, true, &loopback_only),
            None
        );

        let mut trailing_comma_xff = HeaderMap::new();
        trailing_comma_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, "),
        );
        assert_eq!(
            extract_client_ip(&trailing_comma_xff, loopback_peer, true, &loopback_only),
            None
        );

        let mut non_utf8_right_xff = HeaderMap::new();
        non_utf8_right_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"198.51.100.77, \xfe").unwrap(),
        );
        assert_eq!(
            extract_client_ip(&non_utf8_right_xff, loopback_peer, true, &loopback_only),
            None
        );

        let mut bad_real_ip = HeaderMap::new();
        bad_real_ip.insert("x-real-ip", HeaderValue::from_static("not-an-ip"));
        assert_eq!(
            extract_client_ip(&bad_real_ip, loopback_peer, true, &loopback_only),
            None
        );

        // 2. Non-UTF-8 `obs-text` bytes in attacker-controlled leftmost X-Forwarded-For MUST NOT
        //    poison extraction or force fallback to the proxy's internal IP.
        let mut obs_text_single = HeaderMap::new();
        obs_text_single.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xfe, 198.51.100.77").unwrap(),
        );
        assert_eq!(
            extract_client_ip(&obs_text_single, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        let mut obs_text_split = HeaderMap::new();
        obs_text_split.append("x-forwarded-for", HeaderValue::from_bytes(b"\x80").unwrap());
        obs_text_split.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"198.51.100.77").unwrap(),
        );
        assert_eq!(
            extract_client_ip(&obs_text_split, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );
    }

    #[test]
    fn extract_client_ip_canonicalizes_ipv4_mapped_ipv6() {
        let loopback_peer = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let loopback_only = vec!["127.0.0.1/32".parse::<IpCidr>().unwrap()];
        let multi_hop_proxies = vec![
            "127.0.0.1/32".parse::<IpCidr>().unwrap(),
            "10.0.0.0/8".parse::<IpCidr>().unwrap(),
        ];

        // IPv4-mapped IPv6 (`::ffff:a.b.c.d`) canonicalization across dual-stack peers,
        // multi-hop trusted proxies, and client IPs prevents IPv4 ABAC denylist bypasses.
        let mut xff_headers = HeaderMap::new();
        xff_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 198.51.100.77"),
        );
        let mapped_loopback_peer = Some(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()));
        assert_eq!(
            extract_client_ip(&xff_headers, mapped_loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );
        assert_eq!(
            extract_client_ip(
                &HeaderMap::new(),
                mapped_loopback_peer,
                true,
                &loopback_only
            ),
            None
        );
        let mapped_untrusted_peer =
            Some(IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped()));
        assert_eq!(
            extract_client_ip(
                &HeaderMap::new(),
                mapped_untrusted_peer,
                true,
                &loopback_only
            ),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        );
        assert_eq!(
            extract_client_ip(
                &HeaderMap::new(),
                mapped_loopback_peer,
                false,
                &loopback_only
            ),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );

        let mut mapped_multi_hop = HeaderMap::new();
        mapped_multi_hop.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, ::ffff:10.0.0.2"),
        );
        assert_eq!(
            extract_client_ip(&mapped_multi_hop, loopback_peer, true, &multi_hop_proxies),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        let mut mapped_client_xff = HeaderMap::new();
        mapped_client_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("::ffff:198.51.100.77"),
        );
        assert_eq!(
            extract_client_ip(&mapped_client_xff, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        let mut mapped_client_real_ip = HeaderMap::new();
        mapped_client_real_ip.insert(
            "x-real-ip",
            HeaderValue::from_static("  ::ffff:203.0.113.42\t"),
        );
        assert_eq!(
            extract_client_ip(&mapped_client_real_ip, loopback_peer, true, &loopback_only),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)))
        );
    }

    #[test]
    fn extract_client_ip_handles_empty_allowlist_native_ipv6_and_mid_chain_malformed_hop() {
        use std::net::Ipv6Addr;

        let loopback_peer = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // 1. Empty `trusted_proxy_cidrs` slice MUST fail closed to `Some(peer)`, ignoring all
        //    forwarding headers even when `behind_tls_proxy == true`.
        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.42"));
        spoofed.insert("x-real-ip", HeaderValue::from_static("10.0.0.42"));
        assert_eq!(
            extract_client_ip(&spoofed, loopback_peer, true, &[]),
            loopback_peer
        );

        // 2. Native IPv6 peer `::1` matching `::1/128` forwarding a native IPv6 client `2001:db8::42`.
        let v6_loopback_peer = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let v6_trusted = vec!["::1/128".parse::<IpCidr>().unwrap()];
        let mut v6_xff = HeaderMap::new();
        v6_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("2001:db8::99, 2001:db8::42"),
        );
        assert_eq!(
            extract_client_ip(&v6_xff, v6_loopback_peer, true, &v6_trusted),
            Some("2001:db8::42".parse::<IpAddr>().unwrap())
        );

        // 3. Malformed hop immediately to the left of a trusted internal proxy hop MUST fail
        //    closed to `None` (never skipping to attacker-supplied leftmost IP `10.1.1.1`).
        let multi_hop_proxies = vec![
            "127.0.0.1/32".parse::<IpCidr>().unwrap(),
            "10.0.0.0/8".parse::<IpCidr>().unwrap(),
        ];
        let mut bad_mid_hop = HeaderMap::new();
        bad_mid_hop.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.1.1.1, not-an-ip, 10.0.0.2"),
        );
        assert_eq!(
            extract_client_ip(&bad_mid_hop, loopback_peer, true, &multi_hop_proxies),
            None
        );
    }

    #[test]
    fn extract_client_ip_returns_none_when_trusted_proxy_omits_forwarding_headers_and_preserves_rate_limit_peer()
     {
        let loopback_peer = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let loopback_only = vec!["127.0.0.1/32".parse::<IpCidr>().unwrap()];
        let internal_proxy_peer = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        let internal_cidr = vec!["10.0.0.0/8".parse::<IpCidr>().unwrap()];

        // 1. Trusted proxy omitting forwarding headers MUST fail closed to `None`.
        assert_eq!(
            extract_client_ip(&HeaderMap::new(), loopback_peer, true, &loopback_only),
            None
        );
        assert_eq!(
            extract_client_ip(&HeaderMap::new(), internal_proxy_peer, true, &internal_cidr),
            None
        );

        // 2. Unsupported RFC 7239 `Forwarded` header alone still fails closed to `None`.
        let mut forwarded_only = HeaderMap::new();
        forwarded_only.insert("forwarded", HeaderValue::from_static("for=10.0.0.42"));
        assert_eq!(
            extract_client_ip(&forwarded_only, loopback_peer, true, &loopback_only),
            None
        );

        // 3. Direct-client mode (`behind_tls_proxy == false`) preserves `Some(peer)`.
        assert_eq!(
            extract_client_ip(&HeaderMap::new(), loopback_peer, false, &loopback_only),
            loopback_peer
        );

        // 4. Untrusted direct peer in proxy mode preserves `Some(peer)`.
        let untrusted_peer = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(
            extract_client_ip(&HeaderMap::new(), untrusted_peer, true, &loopback_only),
            untrusted_peer
        );

        // 5. ObservedClientIp separation keeps ABAC client_ip = None while rate limiting uses peer_ip.
        let observed = ObservedClientIp {
            peer_ip: loopback_peer,
            client_ip: None,
        };
        assert_eq!(observed.abac_client_ip(), None);
        assert_eq!(observed.rate_limit_source_ip(), loopback_peer);
    }

    #[test]
    fn bounded_window_limiter_enforces_burst_window_reset_fail_closed_and_ipv6_64() {
        // 1. EvictOldest mode (used for audit-denial throttling) bounds buckets in O(1).
        let evict_limiter = BoundedWindowLimiter::new(2, 60, 4, SaturationPolicy::EvictOldest);
        let t0 = Utc::now();

        assert_eq!(
            evict_limiter.check_and_record("alice".to_owned(), t0),
            Ok(())
        );
        assert_eq!(
            evict_limiter.check_and_record("alice".to_owned(), t0 + TimeDelta::seconds(5)),
            Ok(())
        );
        let retry = evict_limiter
            .check_and_record("alice".to_owned(), t0 + TimeDelta::seconds(10))
            .unwrap_err();
        assert!((49..=50).contains(&retry));

        // Window expiry resets the counter.
        assert_eq!(
            evict_limiter.check_and_record("alice".to_owned(), t0 + TimeDelta::seconds(61)),
            Ok(())
        );

        // Hard bucket cap prevents attacker key-rotation OOM.
        for idx in 0..50u32 {
            assert_eq!(
                evict_limiter
                    .check_and_record(format!("attacker_{idx}"), t0 + TimeDelta::seconds(62)),
                Ok(())
            );
            assert!(
                evict_limiter.bucket_count() <= 4,
                "bucket count must never exceed max_buckets"
            );
        }

        // 2. FailClosed mode (used for auth_rate_limiter) rejects unseen keys when saturated
        //    and NEVER evicts active rate-limited buckets.
        let auth_limiter = BoundedWindowLimiter::new(1, 60, 2, SaturationPolicy::FailClosed);
        assert_eq!(
            auth_limiter.check_and_record("victim_or_attacker_1".to_owned(), t0),
            Ok(())
        );
        assert_eq!(
            auth_limiter.check_and_record(
                "victim_or_attacker_2".to_owned(),
                t0 + TimeDelta::seconds(1)
            ),
            Ok(())
        );
        // Active bucket 1 is rate-limited.
        assert!(
            auth_limiter
                .check_and_record(
                    "victim_or_attacker_1".to_owned(),
                    t0 + TimeDelta::seconds(2)
                )
                .is_err()
        );
        // Saturated limiter MUST fail closed for a brand-new key instead of evicting bucket 1.
        for idx in 0..10u32 {
            assert!(
                auth_limiter
                    .check_and_record(format!("flood_{idx}"), t0 + TimeDelta::seconds(3))
                    .is_err()
            );
            assert_eq!(auth_limiter.bucket_count(), 2);
        }
        // Bucket 1 MUST still be rate-limited (was never evicted by the flood).
        assert!(
            auth_limiter
                .check_and_record(
                    "victim_or_attacker_1".to_owned(),
                    t0 + TimeDelta::seconds(4)
                )
                .is_err()
        );
        // Once the window expires, FIFO pruning frees capacity and admits new keys cleanly.
        assert_eq!(
            auth_limiter.check_and_record("after_expiry".to_owned(), t0 + TimeDelta::seconds(62)),
            Ok(())
        );
        assert_eq!(auth_limiter.bucket_count(), 1);

        // 3. IPv6 /64 normalization collapses /128 interface-ID rotations into one bucket,
        //    while preserving IPv4-mapped IPv6 addresses as distinct IPv4 keys.
        let v6_a: IpAddr = "2001:db8:abcd:0012::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:0012:ffff:ffff:ffff:fffe".parse().unwrap();
        let v6_other_subnet: IpAddr = "2001:db8:abcd:0013::1".parse().unwrap();
        assert_eq!(normalize_rate_limit_ip(v6_a), normalize_rate_limit_ip(v6_b));
        assert_eq!(
            normalize_rate_limit_ip(v6_a),
            "2001:db8:abcd:0012::".parse::<IpAddr>().unwrap()
        );
        assert_ne!(
            normalize_rate_limit_ip(v6_a),
            normalize_rate_limit_ip(v6_other_subnet)
        );
        let v4_mapped_1: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        let v4_mapped_2: IpAddr = "::ffff:192.0.2.11".parse().unwrap();
        assert_eq!(
            normalize_rate_limit_ip(v4_mapped_1),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
        );
        assert_ne!(
            normalize_rate_limit_ip(v4_mapped_1),
            normalize_rate_limit_ip(v4_mapped_2)
        );
    }

    #[tokio::test]
    async fn totp_enroll_handler_rejects_already_confirmed_before_argon2_even_when_saturated() {
        use crate::config::Argon2Config;
        use crate::store::{InMemoryIdentityStore, TestClock, TotpEnrollmentRecord};

        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5a".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.argon2_max_concurrency = 1;
        cfg.argon2_max_queue_waiters = 0;
        cfg.argon2_queue_wait_ms = 0;

        let store = Arc::new(InMemoryIdentityStore::new());
        let clock = Arc::new(TestClock::new(Utc::now()));
        let state = AppState::new(
            Arc::new(cfg),
            Arc::clone(&store) as Arc<dyn IdentityStore>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .unwrap();

        let pw = SecretString::new("AlreadyEnrolledPass!1");
        let summary = state
            .auth
            .register("confirmed_totp@veil.test", &pw, AccountRole::User)
            .await
            .unwrap();
        let issued = state
            .auth
            .login("confirmed_totp@veil.test", &pw)
            .await
            .unwrap();
        let claims = state
            .auth
            .authenticate_access_token(&issued.access_token)
            .await
            .unwrap();
        let user_id = UserId::new(summary.user_id).unwrap();
        let now = clock.now();

        let gen1 = store
            .upsert_totp_enrollment(
                TotpEnrollmentRecord {
                    user_id: user_id.clone(),
                    encrypted_seed: vec![0xAA; 36],
                    seed_nonce: [0xBB; 12],
                    key_version: 1,
                    enrollment_generation: 1,
                    confirmed: false,
                    last_used_time_step: None,
                    failed_attempts: 0,
                    window_started_at: None,
                    locked_until: None,
                    created_at: now,
                    updated_at: now,
                    confirmed_at: None,
                    enrolled_by_session_id: Some(claims.session_id),
                    pending_expires_at: Some(now + TimeDelta::seconds(300)),
                },
                1,
                now,
            )
            .await
            .unwrap();
        let commit = store
            .record_totp_success(&user_id, gen1, Some(claims.session_id), 100, true, now)
            .await
            .unwrap();
        assert_eq!(commit, crate::store::TotpCommitOutcome::Accepted);

        // Hold the sole Argon2id permit so any Argon2id attempt would fail with 429 AUTH_BUSY.
        let _held_permit = state.auth.argon2_semaphore().try_acquire_owned().unwrap();

        let err = totp_enroll_handler(
            State(state),
            Extension(claims),
            ObservedClientIp {
                peer_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            },
            Json(TotpEnrollRequest {
                current_password: SecretString::new("WrongPassword!999"),
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            ServerError::Conflict {
                code: "TOTP_ALREADY_ENROLLED",
                ..
            }
        ));
    }
}
