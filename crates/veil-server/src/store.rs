//! Persistence abstractions and clock injection for identity, sessions, and
//! RFC 6238 TOTP MFA state.
//!
//! Provides both:
//! - [`PostgresIdentityStore`]: production PostgreSQL backend powered by `sqlx`
//!   with embedded SQL migrations (`migrations/`).
//! - [`InMemoryIdentityStore`]: concurrency-safe in-memory backend enforcing the
//!   exact same uniqueness, atomic replay-protection, and cascade-revocation
//!   semantics for deterministic CI tests without external services.

use core::fmt;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, PoisonError, Weak};

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use tokio::sync::RwLock;
use uuid::Uuid;
use veil_core::crypto::{
    CipherSuite, KeyWrapAlgorithm, RosterDeviceStatus, SigningAlgorithm, WkekWrapPosture,
    verify_device_roster_transition, verify_wkek_epoch_commitment_transition,
    verify_workspace_authority_transition,
};
use veil_core::storage::BlobId;
use veil_core::{
    DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, MAX_EDIT_LEASE_TTL_SECS,
    MIN_EDIT_LEASE_TTL_SECS, ResourceId, UserId, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId,
    is_workspace_manifest_resource_id,
};

use crate::audit::{
    AuditLogEntry, GENESIS_AUDIT_HASH, NewAuditEvent, truncate_to_micros, verify_audit_chain,
};
use crate::audit_checkpoint::{
    AuditCheckpointRecord, AuditCheckpointSigner, AuditCheckpointSnapshot,
    MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT, MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
};
use crate::auth::{AccountRole, AccountStatus};
use crate::capability::{
    DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER, EphemeralExchangeSession, ExchangeSessionBinding,
    ExchangeSessionStore, MAX_CACHED_EXCHANGE_SESSIONS,
};
use crate::config::DEFAULT_MAX_DEVICES_PER_USER;
use crate::dpop::DpopNonceStore;
use crate::error::ServerError;
use crate::keys::{
    AccountRevocationResult, BlobCommitmentSubmission, CommitResourceBlobInput,
    CommitResourceBlobLegacyCasInput, DeviceKeyStatus, DevicePublicKeyAlgorithm,
    DevicePublicKeyRecord, DeviceRevocationResult, DeviceTrustPosture, ED25519_PUBLIC_KEY_LEN,
    EpochWrapPosture, HardwareIsolationPosture, KeyRotationResult, MLKEM768_CIPHERTEXT_LEN,
    MLKEM768_PUBLIC_KEY_LEN, OpaqueResourceRecord, UserKeyRevocationResult,
    WKEK_STALE_REASON_ACCOUNT_REVOKED, WKEK_STALE_REASON_DEVICE_REVOKED,
    WKEK_STALE_REASON_ENVELOPE_REVOKED, WKEK_STALE_REASON_MEMBER_ROLE_REVOKED, WkekEpochStatus,
    WorkspaceWkekEpochState, WorkspaceWrappedDekRecord, WrappedEnvelopeStatus,
    WrappedKeyEnvelopeRecord, evaluate_blob_commitment_transition, parse_cipher_suite,
    parse_symmetric_wrap_algorithm, parse_wrap_algorithm, validate_classification_tags,
    validate_device_record, validate_envelope_device_algorithm_compatibility,
    validate_opaque_resource_commitment_state, validate_opaque_resource_wkek_state,
    validate_workspace_wrapped_dek, validate_wrapped_envelope,
    verify_blob_commitment_cryptographic_binding,
};
use crate::policy::{
    AbacCondition, AbacEffect, AbacRule, CapabilityConstraints, PolicyAction, WorkspaceRole,
    WorkspaceRoleAssignment,
};
use crate::secret::{SecretString, generate_opaque_token, hash_token};
use crate::signed_rosters::{
    AccountRootIdentityRecord, AppendDeviceRosterRequest, AppendDeviceRosterResult,
    AppendWorkspaceAuthorityRequest, AppendWorkspaceAuthorityResult, DeviceRosterStatementRecord,
    RegisterAccountRootRequest, RegisterAccountRootResult, ResetAccountRootRequest,
    ResetAccountRootResult, WkekCommitmentSubmission, WkekEpochCommitmentRecord,
    WorkspaceAuthorityStatementRecord, authority_role_to_workspace_role, ct_eq_32, ct_eq_slice,
    map_authority_crypto_err, map_roster_crypto_err, map_wkek_crypto_err, pg_bytes_to_array,
    pg_i64_to_u64, reconcile_genesis_roster_with_devices, reconcile_roster_transition_with_devices,
    resolve_wkek_commitment_signer_vk, u64_to_pg_i64, verify_wkek_commitment_envelope_binding,
};

/// Abstract clock source enabling deterministic time-step and TTL testing.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Returns the current UTC timestamp.
    fn now(&self) -> DateTime<Utc>;
}

/// Production wall-clock backed by `Utc::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Deterministic, lock-free mock clock for testing session expiration,
/// TOTP time-step windows, replay protection, and rate-limit lockouts.
#[derive(Debug)]
pub struct TestClock {
    unix_secs: AtomicI64,
}

impl TestClock {
    /// Creates a mock clock initialized to the provided UTC timestamp.
    #[must_use]
    pub fn new(initial: DateTime<Utc>) -> Self {
        Self {
            unix_secs: AtomicI64::new(initial.timestamp()),
        }
    }

    /// Advances the mock clock by `seconds` (may be negative for skew tests).
    pub fn advance_secs(&self, seconds: i64) {
        self.unix_secs.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Sets the mock clock to an exact UTC timestamp.
    pub fn set(&self, timestamp: DateTime<Utc>) {
        self.unix_secs
            .store(timestamp.timestamp(), Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        let secs = self.unix_secs.load(Ordering::SeqCst);
        Utc.timestamp_opt(secs, 0).single().unwrap_or_else(Utc::now)
    }
}

/// Persisted account record.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountRecord {
    /// Opaque account identifier.
    pub user_id: UserId,
    /// Normalized lowercase username.
    pub username: String,
    /// PHC-formatted Argon2id password hash with per-user salt.
    pub password_hash: String,
    /// Authorization role (`user` or `admin`).
    pub role: AccountRole,
    /// Account lifecycle state.
    pub status: AccountStatus,
    /// Monotonic counter incremented on every credential rotation.
    pub credentials_version: i64,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
    /// Timestamp of the last lifecycle status transition.
    pub status_changed_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRecord")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.role)
            .field("status", &self.status)
            .field("credentials_version", &self.credentials_version)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("status_changed_at", &self.status_changed_at)
            .finish()
    }
}

/// Persisted session record storing only SHA-256 digests of opaque tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Unique session identifier.
    pub session_id: Uuid,
    /// Owning user identifier.
    pub user_id: UserId,
    /// Optional `device_id` bound to this session (`NULL` until first verified `DPoP` proof or v3 enroll).
    pub device_id: Option<DeviceId>,
    /// SHA-256 hash of the current short-lived access token.
    pub access_token_hash: [u8; 32],
    /// SHA-256 hash of the current refresh token.
    pub refresh_token_hash: [u8; 32],
    /// Access token expiration timestamp.
    pub access_expires_at: DateTime<Utc>,
    /// Refresh token expiration timestamp.
    pub refresh_expires_at: DateTime<Utc>,
    /// Revocation timestamp (`None` while active).
    pub revoked_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Timestamp of the most recent refresh token rotation.
    pub last_refreshed_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRecord")
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("access_token_hash", &"[REDACTED]")
            .field("refresh_token_hash", &"[REDACTED]")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("created_at", &self.created_at)
            .field("last_refreshed_at", &self.last_refreshed_at)
            .finish()
    }
}

/// Summary of an account's active devices and Ed25519 `DPoP` enrollment coverage
/// used by the ADR-005 §4.2 Phase 2 one-way downgrade ratchet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountDpopDeviceSummary {
    /// Total count of `status = 'active'` devices owned by the user.
    pub active_devices: usize,
    /// Count of `status = 'active'` devices owned by the user with `public_key_ed25519 IS NOT NULL`.
    pub active_ed25519_devices: usize,
}

/// Default maximum number of devices returned per page on device inventory endpoints.
pub const DEFAULT_DEVICE_LIST_LIMIT: u32 = 100;

/// Hard server-enforced ceiling on devices returned per page.
pub const MAX_DEVICE_LIST_LIMIT: u32 = 200;

/// Default maximum number of active workspace edit leases returned by list endpoints.
pub const DEFAULT_EDIT_LEASE_LIST_LIMIT: u32 = 200;

/// Hard server-enforced ceiling on active workspace edit leases returned per list query.
pub const MAX_EDIT_LEASE_LIST_LIMIT: u32 = 500;

/// Minimum interval in seconds between opportunistic expired-lease prunes in
/// [`PostgresKeyVaultStore`] and [`InMemoryKeyVaultStore`].
const EDIT_LEASE_PRUNE_INTERVAL_SECS: i64 = 10;

/// Maximum number of expired rows deleted per opportunistic prune batch (`FOR UPDATE SKIP LOCKED`).
const EDIT_LEASE_PRUNE_BATCH_LIMIT: i64 = 500;

/// Persisted RFC 6238 TOTP enrollment record with AES-256-GCM encrypted seed.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpEnrollmentRecord {
    /// Owning user identifier.
    pub user_id: UserId,
    /// AES-256-GCM ciphertext (+ authentication tag) of raw TOTP seed bytes.
    pub encrypted_seed: Vec<u8>,
    /// 96-bit random AES-GCM nonce.
    pub seed_nonce: [u8; 12],
    /// Server key version used to encrypt the seed.
    pub key_version: i32,
    /// Monotonic generation incremented on every unconfirmed re-enrollment (`>= 1`).
    pub enrollment_generation: i64,
    /// Whether the user has confirmed enrollment with a valid TOTP code.
    pub confirmed: bool,
    /// Highest RFC 6238 time-step already consumed (prevents replay).
    pub last_used_time_step: Option<i64>,
    /// Consecutive failed verification attempts in the current rate-limit window.
    pub failed_attempts: i32,
    /// Start of the active rate-limit window.
    pub window_started_at: Option<DateTime<Utc>>,
    /// Lockout expiration timestamp when brute-force limit is exceeded.
    pub locked_until: Option<DateTime<Utc>>,
    /// Enrollment creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Timestamp of the latest enrollment mutation.
    pub updated_at: DateTime<Utc>,
    /// Enrollment confirmation timestamp.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// Session that initiated this pending enrollment (`None` after confirmation or session deletion).
    pub enrolled_by_session_id: Option<Uuid>,
    /// Expiration deadline for confirming this pending enrollment (`None` after confirmation).
    pub pending_expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for TotpEnrollmentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollmentRecord")
            .field("user_id", &self.user_id)
            .field("encrypted_seed", &"[REDACTED]")
            .field("seed_nonce", &"[REDACTED]")
            .field("key_version", &self.key_version)
            .field("enrollment_generation", &self.enrollment_generation)
            .field("confirmed", &self.confirmed)
            .field("last_used_time_step", &self.last_used_time_step)
            .field("failed_attempts", &self.failed_attempts)
            .field("window_started_at", &self.window_started_at)
            .field("locked_until", &self.locked_until)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("confirmed_at", &self.confirmed_at)
            .field("enrolled_by_session_id", &self.enrolled_by_session_id)
            .field("pending_expires_at", &self.pending_expires_at)
            .finish()
    }
}

/// Persisted TOTP step-up assertion bound to a specific active session.
#[derive(Clone, PartialEq, Eq)]
pub struct StepUpRecord {
    /// Unique assertion identifier.
    pub assertion_id: Uuid,
    /// Bound session identifier.
    pub session_id: Uuid,
    /// Bound user identifier.
    pub user_id: UserId,
    /// SHA-256 hash of the opaque step-up token presented in `X-Veil-Step-Up`.
    pub token_hash: [u8; 32],
    /// RFC 6238 time-step verified when issuing this assertion.
    pub verified_time_step: i64,
    /// Issuance timestamp.
    pub issued_at: DateTime<Utc>,
    /// Freshness expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Optional revocation timestamp.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for StepUpRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpRecord")
            .field("assertion_id", &self.assertion_id)
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("token_hash", &"[REDACTED]")
            .field("verified_time_step", &self.verified_time_step)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
}

/// Outcome returned when recording a failed TOTP attempt against rate limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpRateLimitState {
    /// Caller still has attempts remaining within the active window.
    NotLocked {
        /// Number of failed attempts recorded in the current window.
        failed_attempts: u32,
    },
    /// Caller has exceeded the maximum attempts and is temporarily locked out.
    Locked {
        /// Seconds remaining until lockout expires.
        retry_after_secs: u64,
    },
    /// Enrollment generation changed concurrently; newer enrollment counters were not mutated.
    EnrollmentChanged,
}

/// Atomic outcome of committing a verified TOTP time-step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpCommitOutcome {
    /// Time-step was strictly newer and account was not locked; state updated.
    Accepted,
    /// Time-step was already consumed (`time_step <= last_used_time_step`).
    ReplayDetected,
    /// Account is currently locked out due to prior failed TOTP attempts.
    RateLimited {
        /// Seconds remaining until lockout expires.
        retry_after_secs: u64,
    },
    /// Enrollment generation changed concurrently (or step-up attempted on an unconfirmed row).
    EnrollmentChanged,
    /// Pending enrollment was already confirmed concurrently before this confirmation committed.
    AlreadyConfirmed,
    /// Pending enrollment was initiated by a different session (or initiating session was deleted).
    PendingSessionMismatch,
    /// Pending enrollment expired (`now >= pending_expires_at`) before confirmation committed.
    PendingExpired,
}

/// Result of transitioning an account's lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusTransitionResult {
    /// Updated account status.
    pub status: AccountStatus,
    /// Number of active sessions immediately revoked by this transition.
    pub revoked_sessions: u64,
}

/// Parameters for atomically rotating a session's access and refresh tokens.
#[derive(Clone, Copy)]
pub struct SessionRotation {
    /// Session to rotate.
    pub session_id: Uuid,
    /// Expected SHA-256 digest of the currently active refresh token (CAS guard).
    pub expected_refresh_hash: [u8; 32],
    /// SHA-256 digest of the newly issued access token.
    pub new_access_hash: [u8; 32],
    /// SHA-256 digest of the newly issued refresh token.
    pub new_refresh_hash: [u8; 32],
    /// Expiration of the new access token.
    pub new_access_expires_at: DateTime<Utc>,
    /// Expiration of the new refresh token.
    pub new_refresh_expires_at: DateTime<Utc>,
    /// Current server timestamp.
    pub now: DateTime<Utc>,
    /// When `true`, atomically asserts `sessions.device_id IS NULL` during token rotation
    /// and returns [`ServerError::DpopProofMissing`] if the session became device-bound
    /// concurrently between inspection and rotation (ADR-005 §3.3.1).
    pub require_unbound: bool,
}

impl fmt::Debug for SessionRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRotation")
            .field("session_id", &self.session_id)
            .field("expected_refresh_hash", &"[REDACTED]")
            .field("new_access_hash", &"[REDACTED]")
            .field("new_refresh_hash", &"[REDACTED]")
            .field("new_access_expires_at", &self.new_access_expires_at)
            .field("new_refresh_expires_at", &self.new_refresh_expires_at)
            .field("now", &self.now)
            .field("require_unbound", &self.require_unbound)
            .finish()
    }
}

/// Per-user session retention and concurrency bounds enforced transactionally on login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCreationLimits {
    /// Maximum concurrent active (unrevoked, unexpired) sessions per user including the new session (`>= 1`).
    pub max_active_per_user: usize,
    /// Maximum total retained session rows (active + inactive) per user including the new session (`>= max_active_per_user`).
    pub max_retained_per_user: usize,
}

/// Parameters for atomically rotating an account password under `credentials_version`,
/// account status, caller-session liveness, and live confirmed-TOTP step-up guards.
#[derive(Clone)]
pub struct PasswordRotation {
    /// Target user identifier.
    pub user_id: UserId,
    /// Expected `credentials_version` observed before password verification (CAS guard).
    pub expected_credentials_version: i64,
    /// Fresh salted `Argon2id` password hash.
    pub new_password_hash: String,
    /// Caller's currently active session preserved across rotation.
    pub keep_session_id: Uuid,
    /// Verified `X-Veil-Step-Up` assertion identifier whose live unrevoked/unexpired
    /// status is re-verified atomically inside the password-rotation transaction when
    /// the account has confirmed TOTP enrollment.
    pub step_up_assertion_id: Option<Uuid>,
    /// Current server timestamp.
    pub now: DateTime<Utc>,
}

impl fmt::Debug for PasswordRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordRotation")
            .field("user_id", &self.user_id)
            .field(
                "expected_credentials_version",
                &self.expected_credentials_version,
            )
            .field("new_password_hash", &"[REDACTED]")
            .field("keep_session_id", &self.keep_session_id)
            .field("step_up_assertion_id", &self.step_up_assertion_id)
            .field("now", &self.now)
            .finish()
    }
}

/// Paginated slice of registered device keys owned by a single user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceListPage {
    /// Devices ordered deterministically by `(enrolled_at ASC, device_id ASC)`.
    pub devices: Vec<DevicePublicKeyRecord>,
    /// `true` if at least one more matching device exists beyond `offset + devices.len()`.
    pub has_more: bool,
    /// Next `offset` cursor when `has_more == true`.
    pub next_offset: Option<u64>,
}

/// Persisted zero-knowledge advisory document edit lease.
///
/// Stores strictly opaque identifiers, a CSPRNG `lease_token` (zeroized on drop and
/// redacted in `Debug`), and UTC timestamps — never filenames, paths, or document content.
#[derive(Clone, PartialEq, Eq)]
pub struct DocumentEditLeaseRecord {
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Opaque non-manifest document resource identifier.
    pub resource_id: ResourceId,
    /// Opaque user account identifier of the active lease holder.
    pub holder_user_id: UserId,
    /// Opaque device identifier of the active lease holder.
    pub holder_device_id: DeviceId,
    /// High-entropy opaque lease token (never exposed to non-holders or `GET` endpoints).
    pub lease_token: SecretString,
    /// UTC timestamp when the current holder originally acquired the lease (microsecond precision).
    pub acquired_at: DateTime<Utc>,
    /// UTC timestamp when this lease expires if not renewed (strictly `> acquired_at`).
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for DocumentEditLeaseRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentEditLeaseRecord")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("holder_user_id", &self.holder_user_id)
            .field("holder_device_id", &self.holder_device_id)
            .field("lease_token", &"[REDACTED]")
            .field("acquired_at", &self.acquired_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Public/non-holder view of an active document edit lease (structurally omits `lease_token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditLeaseView {
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Opaque non-manifest document resource identifier.
    pub resource_id: ResourceId,
    /// Opaque user identifier currently holding the lease.
    pub holder_user_id: UserId,
    /// Opaque device identifier currently holding the lease.
    pub holder_device_id: DeviceId,
    /// UTC timestamp when the current holder acquired the lease.
    pub acquired_at: DateTime<Utc>,
    /// UTC timestamp when the lease expires.
    pub expires_at: DateTime<Utc>,
}

impl From<&DocumentEditLeaseRecord> for EditLeaseView {
    fn from(rec: &DocumentEditLeaseRecord) -> Self {
        Self {
            workspace_id: rec.workspace_id.clone(),
            resource_id: rec.resource_id.clone(),
            holder_user_id: rec.holder_user_id.clone(),
            holder_device_id: rec.holder_device_id.clone(),
            acquired_at: rec.acquired_at,
            expires_at: rec.expires_at,
        }
    }
}

/// Outcome of an atomic [`KeyVaultStore::acquire_edit_lease`] operation.
#[derive(Clone, PartialEq, Eq)]
pub struct AcquireEditLeaseResult {
    /// `true` if caller acquired or renewed the lease; `false` if another active
    /// `(holder_user_id, holder_device_id)` currently holds it.
    pub acquired: bool,
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Opaque non-manifest document resource identifier.
    pub resource_id: ResourceId,
    /// Opaque user identifier of the current active lease holder (caller when `acquired == true`).
    pub holder_user_id: UserId,
    /// Opaque device identifier of the current active lease holder (caller's device when `acquired == true`).
    pub holder_device_id: DeviceId,
    /// Present (`Some`) strictly when `acquired == true`; strictly `None` when `acquired == false`.
    pub lease_token: Option<SecretString>,
    /// UTC timestamp when the active holder acquired the lease.
    pub acquired_at: DateTime<Utc>,
    /// UTC timestamp when the active lease expires.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for AcquireEditLeaseResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcquireEditLeaseResult")
            .field("acquired", &self.acquired)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("holder_user_id", &self.holder_user_id)
            .field("holder_device_id", &self.holder_device_id)
            .field(
                "lease_token",
                &self.lease_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("acquired_at", &self.acquired_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Outcome of an atomic [`KeyVaultStore::release_edit_lease`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseEditLeaseResult {
    /// `true` if a matching active non-expired lease was deleted.
    pub released: bool,
    /// Previous holder's opaque `UserId` when `released == true`, else `None`.
    pub previous_holder_user_id: Option<UserId>,
    /// Previous holder's opaque `DeviceId` when `released == true`, else `None`.
    pub previous_holder_device_id: Option<DeviceId>,
}

/// Bounded list of active non-expired edit leases in a workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceEditLeaseList {
    /// Active non-expired leases ordered deterministically by `resource_id ASC`.
    pub leases: Vec<EditLeaseView>,
    /// `true` if at least one more active lease exists beyond the requested `limit`.
    pub truncated: bool,
}

fn ensure_non_manifest_edit_lease_resource(resource_id: &ResourceId) -> Result<(), ServerError> {
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(ServerError::BadRequest {
            code: "RESERVED_MANIFEST_RESOURCE_ID",
            message: "workspace manifest resources cannot hold document edit leases".to_owned(),
        });
    }
    Ok(())
}

fn validate_edit_lease_ttl(ttl_secs: u64) -> Result<i64, ServerError> {
    if !(MIN_EDIT_LEASE_TTL_SECS..=MAX_EDIT_LEASE_TTL_SECS).contains(&ttl_secs) {
        return Err(ServerError::BadRequest {
            code: "INVALID_EDIT_LEASE_TTL",
            message: format!(
                "edit lease ttl_secs must be between {MIN_EDIT_LEASE_TTL_SECS} and {MAX_EDIT_LEASE_TTL_SECS} seconds"
            ),
        });
    }
    i64::try_from(ttl_secs).map_err(|_| ServerError::BadRequest {
        code: "INVALID_EDIT_LEASE_TTL",
        message: "edit lease ttl_secs out of range".to_owned(),
    })
}

fn validate_edit_lease_list_limit(limit: u32) -> Result<u32, ServerError> {
    if limit == 0 || limit > MAX_EDIT_LEASE_LIST_LIMIT {
        return Err(ServerError::BadRequest {
            code: "INVALID_PAGINATION",
            message: format!("limit must be between 1 and {MAX_EDIT_LEASE_LIST_LIMIT}"),
        });
    }
    Ok(limit)
}

/// Persistence interface for user accounts, sessions, TOTP enrollments, and
/// step-up MFA assertions.
#[async_trait]
pub trait IdentityStore: Send + Sync + fmt::Debug {
    /// Inserts a new user account, failing with `USERNAME_TAKEN` on duplicate username.
    async fn create_account(&self, account: AccountRecord) -> Result<(), ServerError>;

    /// Atomically inserts the initial administrator account, failing with
    /// `ADMIN_ALREADY_BOOTSTRAPPED` if any administrator account already exists.
    async fn create_initial_admin(&self, account: AccountRecord) -> Result<(), ServerError>;

    /// Looks up an account by normalized lowercase username.
    async fn find_account_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AccountRecord>, ServerError>;

    /// Looks up an account by opaque `UserId`.
    async fn find_account_by_id(
        &self,
        user_id: &UserId,
    ) -> Result<Option<AccountRecord>, ServerError>;

    /// Atomically verifies `expected_credentials_version`, active account status,
    /// live `keep_session_id`, and live confirmed-TOTP step-up assertion, replaces the
    /// `Argon2id` password hash, increments `credentials_version`, and revokes all
    /// sessions other than `keep_session_id` (plus their step-ups).
    async fn rotate_password_hash(
        &self,
        rotation: PasswordRotation,
    ) -> Result<(i64, u64), ServerError>;

    /// Transitions an account's lifecycle status. When transitioning to
    /// `Suspended` or `Revoked`, atomically revokes all active sessions and
    /// step-up assertions for the user.
    async fn set_account_status(
        &self,
        user_id: &UserId,
        new_status: AccountStatus,
        now: DateTime<Utc>,
    ) -> Result<StatusTransitionResult, ServerError>;

    /// Atomically verifies the account is active and matches `expected_credentials_version`,
    /// enforces per-user active & retained session bounds (`limits`), and persists
    /// the newly issued session record.
    async fn create_session(
        &self,
        session: SessionRecord,
        expected_credentials_version: i64,
        limits: SessionCreationLimits,
    ) -> Result<(), ServerError>;

    /// Finds a session by SHA-256 hash of its access token.
    async fn find_session_by_access_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>, ServerError>;

    /// Finds a session by SHA-256 hash of its refresh token.
    async fn find_session_by_refresh_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>, ServerError>;

    /// Atomically rotates access and refresh token hashes for an active session
    /// only if its stored refresh token hash matches `expected_refresh_hash`.
    async fn rotate_session_tokens(&self, rotation: SessionRotation) -> Result<(), ServerError>;

    /// Revokes a single session and any step-up assertions bound to it.
    async fn revoke_session(&self, session_id: Uuid, now: DateTime<Utc>)
    -> Result<(), ServerError>;

    /// Atomically binds an unbound, unrevoked session to an active `device_id`
    /// owned by `user_id` strictly obeying ADR-005 §3.4.1 lock order (Level 4
    /// `device_public_keys FOR SHARE` BEFORE Level 5 `UPDATE sessions`).
    ///
    /// Idempotent when the session is already bound to the same `device_id`;
    /// fails closed with `403 DPOP_SESSION_DEVICE_MISMATCH` if bound to a different
    /// device, `403 DPOP_DEVICE_REVOKED` if the device is missing/revoked/foreign,
    /// or `401 SESSION_REVOKED` if the session has already been revoked.
    async fn bind_session_device(
        &self,
        session_id: Uuid,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<(), ServerError>;

    /// Atomically revokes all active sessions currently bound to `device_id`
    /// and any active `step_up_assertions` attached to those sessions.
    async fn revoke_sessions_for_device(
        &self,
        device_id: &DeviceId,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError>;

    /// Atomically verifies `accounts.status == Active`, `credentials_version == expected_credentials_version`,
    /// and that `record.enrolled_by_session_id` is an active, unrevoked, unexpired session owned by
    /// `record.user_id`, then inserts a pending unconfirmed TOTP enrollment (`enrollment_generation = 1`)
    /// or replaces an existing UNCONFIRMED enrollment (incrementing `enrollment_generation`).
    /// Fails closed with `409 TOTP_ALREADY_ENROLLED` if a confirmed enrollment already exists.
    /// Returns the committed `enrollment_generation`.
    async fn upsert_totp_enrollment(
        &self,
        record: TotpEnrollmentRecord,
        expected_credentials_version: i64,
        now: DateTime<Utc>,
    ) -> Result<i64, ServerError>;

    /// Loads a user's TOTP enrollment record, if any.
    async fn find_totp_enrollment(
        &self,
        user_id: &UserId,
    ) -> Result<Option<TotpEnrollmentRecord>, ServerError>;

    /// Atomically verifies `expected_enrollment_generation`, confirmation state,
    /// pending session & TTL (when `confirm == true`), lockout state (`locked_until <= now`),
    /// and monotonic `last_used_time_step < time_step`, updates `last_used_time_step`,
    /// optionally marks `confirmed = true` (clearing pending binding fields), and
    /// clears failed-attempt counters.
    async fn record_totp_success(
        &self,
        user_id: &UserId,
        expected_enrollment_generation: i64,
        expected_confirm_session_id: Option<Uuid>,
        time_step: i64,
        confirm: bool,
        now: DateTime<Utc>,
    ) -> Result<TotpCommitOutcome, ServerError>;

    /// Atomically increments failed TOTP attempts within the rate-limit window ONLY
    /// if `enrollment_generation` matches `expected_enrollment_generation`, locking
    /// TOTP verification once `max_attempts` is reached.
    async fn record_totp_failure(
        &self,
        user_id: &UserId,
        expected_enrollment_generation: i64,
        now: DateTime<Utc>,
        max_attempts: u32,
        window_secs: i64,
    ) -> Result<TotpRateLimitState, ServerError>;

    /// Persists a freshly issued TOTP step-up assertion.
    async fn create_step_up_assertion(&self, record: StepUpRecord) -> Result<(), ServerError>;

    /// Looks up a step-up assertion by SHA-256 digest of its token.
    async fn find_step_up_by_token_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<StepUpRecord>, ServerError>;

    /// Returns the underlying [`InMemoryIdentityStore`] when backed by the in-memory
    /// backend so [`crate::http::AppState`] can wire atomic Level 4 -> Level 5 store parity.
    #[doc(hidden)]
    fn as_in_memory_identity_store(&self) -> Option<&InMemoryIdentityStore> {
        None
    }
}

// ---------------------------------------------------------------------------
// In-Memory Identity Store
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MemoryState {
    accounts_by_id: HashMap<String, AccountRecord>,
    user_id_by_username: HashMap<String, String>,
    sessions_by_id: HashMap<Uuid, SessionRecord>,
    totp_by_user: HashMap<String, TotpEnrollmentRecord>,
    step_ups_by_hash: HashMap<[u8; 32], StepUpRecord>,
}

fn revoke_device_sessions_in_memory(
    state: &mut MemoryState,
    owner_user_id: Option<&UserId>,
    device_id: &DeviceId,
    now: DateTime<Utc>,
) -> u64 {
    let mut affected_session_ids = HashSet::new();
    let mut revoked_sessions = 0u64;
    for session in state.sessions_by_id.values_mut() {
        let user_matches = owner_user_id.is_none_or(|uid| session.user_id == *uid);
        if user_matches && session.device_id.as_ref() == Some(device_id) {
            affected_session_ids.insert(session.session_id);
            if session.revoked_at.is_none() {
                session.revoked_at = Some(now);
                revoked_sessions += 1;
            }
        }
    }
    if !affected_session_ids.is_empty() {
        for step_up in state.step_ups_by_hash.values_mut() {
            if affected_session_ids.contains(&step_up.session_id) && step_up.revoked_at.is_none() {
                step_up.revoked_at = Some(now);
            }
        }
    }
    revoked_sessions
}

fn revoke_all_user_sessions_in_memory(
    state: &mut MemoryState,
    user_id: &UserId,
    now: DateTime<Utc>,
) -> u64 {
    let mut revoked_sessions = 0u64;
    for session in state.sessions_by_id.values_mut() {
        if session.user_id == *user_id && session.revoked_at.is_none() {
            session.revoked_at = Some(now);
            revoked_sessions += 1;
        }
    }
    for step_up in state.step_ups_by_hash.values_mut() {
        if step_up.user_id == *user_id && step_up.revoked_at.is_none() {
            step_up.revoked_at = Some(now);
        }
    }
    revoked_sessions
}

/// Thread-safe in-memory [`IdentityStore`] implementation for deterministic tests.
#[derive(Debug, Default)]
pub struct InMemoryIdentityStore {
    state: Arc<RwLock<MemoryState>>,
    linked_key_vault: std::sync::RwLock<Option<Weak<RwLock<MemoryKeyVaultState>>>>,
}

impl InMemoryIdentityStore {
    /// Creates an empty in-memory identity store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a bidirectionally linked `(InMemoryIdentityStore, InMemoryKeyVaultStore)` pair
    /// enforcing strict Level 4 (`key_vault`) -> Level 5 (`identity`) lock ordering and full
    /// atomic session-binding / cascade-revocation parity with PostgreSQL.
    #[must_use]
    pub fn new_linked_pair(max_devices_per_user: usize) -> (Self, InMemoryKeyVaultStore) {
        let identity = Self::new();
        let key_vault = InMemoryKeyVaultStore::with_max_devices_per_user(max_devices_per_user);
        identity.link_key_vault(&key_vault);
        (identity, key_vault)
    }

    /// Creates a fully linked `(InMemoryIdentityStore, InMemoryPolicyStore, InMemoryKeyVaultStore)`
    /// triple enforcing strict `Policy (L1) -> KeyVault (L2/L3/L4/L5) -> Identity (L3b/L5)` lock
    /// ordering and full ADR-005 Story 2 stale-WKEK and atomic rotation parity with PostgreSQL.
    #[must_use]
    pub fn new_linked_triple(
        max_devices_per_user: usize,
    ) -> (Self, InMemoryPolicyStore, InMemoryKeyVaultStore) {
        let identity = Self::new();
        let policy = InMemoryPolicyStore::new();
        let key_vault = InMemoryKeyVaultStore::with_max_devices_per_user(max_devices_per_user);
        identity.link_key_vault(&key_vault);
        policy.link_key_vault(&key_vault);
        policy.link_identity(&identity);
        (identity, policy, key_vault)
    }

    /// Bidirectionally links this identity store with `key_vault` using `Weak` handles
    /// so `bind_session_device`, `revoke_device_key`, `revoke_all_user_keys`, and
    /// `revoke_sessions_for_device` execute atomically in strict Level 4 -> Level 5 order.
    pub fn link_key_vault(&self, key_vault: &InMemoryKeyVaultStore) {
        *self
            .linked_key_vault
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&key_vault.state));
        *key_vault
            .linked_identity
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&self.state));
    }

    fn linked_key_vault_state(&self) -> Option<Arc<RwLock<MemoryKeyVaultState>>> {
        self.linked_key_vault
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
    }
}

#[async_trait]
impl IdentityStore for InMemoryIdentityStore {
    fn as_in_memory_identity_store(&self) -> Option<&InMemoryIdentityStore> {
        Some(self)
    }

    async fn create_account(&self, account: AccountRecord) -> Result<(), ServerError> {
        let mut guard = self.state.write().await;
        if guard.user_id_by_username.contains_key(&account.username) {
            return Err(ServerError::Conflict {
                code: "USERNAME_TAKEN",
                message: "username is already registered".to_owned(),
            });
        }
        let id_str = account.user_id.as_str().to_owned();
        guard
            .user_id_by_username
            .insert(account.username.clone(), id_str.clone());
        guard.accounts_by_id.insert(id_str, account);
        Ok(())
    }

    async fn create_initial_admin(&self, account: AccountRecord) -> Result<(), ServerError> {
        let mut guard = self.state.write().await;
        if guard
            .accounts_by_id
            .values()
            .any(|existing| existing.role == AccountRole::Admin)
        {
            return Err(ServerError::Conflict {
                code: "ADMIN_ALREADY_BOOTSTRAPPED",
                message: "initial administrator account has already been bootstrapped".to_owned(),
            });
        }
        if guard.user_id_by_username.contains_key(&account.username) {
            return Err(ServerError::Conflict {
                code: "USERNAME_TAKEN",
                message: "username is already registered".to_owned(),
            });
        }
        let id_str = account.user_id.as_str().to_owned();
        guard
            .user_id_by_username
            .insert(account.username.clone(), id_str.clone());
        guard.accounts_by_id.insert(id_str, account);
        Ok(())
    }

    async fn find_account_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AccountRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .user_id_by_username
            .get(username)
            .and_then(|id| guard.accounts_by_id.get(id))
            .cloned())
    }

    async fn find_account_by_id(
        &self,
        user_id: &UserId,
    ) -> Result<Option<AccountRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard.accounts_by_id.get(user_id.as_str()).cloned())
    }

    #[allow(clippy::too_many_lines)]
    async fn rotate_password_hash(
        &self,
        rotation: PasswordRotation,
    ) -> Result<(i64, u64), ServerError> {
        // Strict InMemory Lock DAG: acquire KeyVault.write() BEFORE Identity.write()
        // so edit leases bound to revoked sessions' devices are released atomically.
        let kv_state = self.linked_key_vault_state();
        let mut kv_guard = match kv_state.as_ref() {
            Some(kv) => Some(kv.write().await),
            None => None,
        };
        let mut guard = self.state.write().await;

        let (status, current_version) = {
            let account = guard
                .accounts_by_id
                .get(rotation.user_id.as_str())
                .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
            (account.status, account.credentials_version)
        };
        if status != AccountStatus::Active {
            return Err(ServerError::AccountInactive { status });
        }
        if current_version != rotation.expected_credentials_version {
            return Err(ServerError::Conflict {
                code: "CREDENTIALS_CONFLICT",
                message:
                    "account credentials were modified concurrently; retry with current credentials"
                        .to_owned(),
            });
        }

        let keep_session = guard
            .sessions_by_id
            .get(&rotation.keep_session_id)
            .ok_or(ServerError::SessionInvalid)?;
        if keep_session.user_id != rotation.user_id {
            return Err(ServerError::SessionInvalid);
        }
        if keep_session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        if rotation.now >= keep_session.access_expires_at {
            return Err(ServerError::SessionExpired);
        }
        let keep_device_id = keep_session.device_id.clone();

        if guard
            .totp_by_user
            .get(rotation.user_id.as_str())
            .is_some_and(|rec| rec.confirmed)
        {
            let Some(assertion_id) = rotation.step_up_assertion_id else {
                return Err(ServerError::TotpStepUpRequired);
            };
            let step_up = guard
                .step_ups_by_hash
                .values()
                .find(|s| s.assertion_id == assertion_id)
                .ok_or(ServerError::TotpStepUpInvalid)?;
            if step_up.user_id != rotation.user_id
                || step_up.session_id != rotation.keep_session_id
                || step_up.revoked_at.is_some()
            {
                return Err(ServerError::TotpStepUpInvalid);
            }
            if rotation.now >= step_up.expires_at {
                return Err(ServerError::TotpStepUpExpired);
            }
        }

        let account = guard
            .accounts_by_id
            .get_mut(rotation.user_id.as_str())
            .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
        account.password_hash = rotation.new_password_hash;
        account.credentials_version = account
            .credentials_version
            .checked_add(1)
            .ok_or_else(|| ServerError::Internal("credentials_version overflow".to_owned()))?;
        account.updated_at = rotation.now;
        let version = account.credentials_version;

        let mut revoked_sessions = 0u64;
        let mut revoked_device_ids: HashSet<String> = HashSet::new();
        for session in guard.sessions_by_id.values_mut() {
            if session.user_id == rotation.user_id
                && session.session_id != rotation.keep_session_id
                && session.revoked_at.is_none()
            {
                session.revoked_at = Some(rotation.now);
                revoked_sessions += 1;
                if let Some(ref dev_id) = session.device_id
                    && keep_device_id.as_ref() != Some(dev_id)
                {
                    revoked_device_ids.insert(dev_id.as_str().to_owned());
                }
            }
        }
        for step_up in guard.step_ups_by_hash.values_mut() {
            if step_up.user_id == rotation.user_id
                && step_up.session_id != rotation.keep_session_id
                && step_up.revoked_at.is_none()
            {
                step_up.revoked_at = Some(rotation.now);
            }
        }
        if !revoked_device_ids.is_empty()
            && let Some(kv_g) = kv_guard.as_mut()
        {
            delete_edit_leases_for_user_devices_mem(kv_g, &rotation.user_id, &revoked_device_ids);
        }

        Ok((version, revoked_sessions))
    }

    async fn set_account_status(
        &self,
        user_id: &UserId,
        new_status: AccountStatus,
        now: DateTime<Utc>,
    ) -> Result<StatusTransitionResult, ServerError> {
        // Strict InMemory Lock DAG: acquire KeyVault.write() BEFORE Identity.write()
        // when suspending or revoking so active edit leases are released atomically.
        let kv_state = if new_status == AccountStatus::Active {
            None
        } else {
            self.linked_key_vault_state()
        };
        let mut kv_guard = match kv_state.as_ref() {
            Some(kv) => Some(kv.write().await),
            None => None,
        };
        let mut guard = self.state.write().await;
        let account = guard
            .accounts_by_id
            .get_mut(user_id.as_str())
            .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;

        if account.status == AccountStatus::Revoked && new_status != AccountStatus::Revoked {
            return Err(ServerError::Conflict {
                code: "ACCOUNT_PERMANENTLY_REVOKED",
                message: "permanently revoked accounts cannot be reactivated".to_owned(),
            });
        }

        account.status = new_status;
        account.updated_at = now;
        account.status_changed_at = Some(now);

        let mut revoked_sessions = 0u64;
        if new_status != AccountStatus::Active {
            for session in guard.sessions_by_id.values_mut() {
                if session.user_id == *user_id && session.revoked_at.is_none() {
                    session.revoked_at = Some(now);
                    revoked_sessions += 1;
                }
            }
            for step_up in guard.step_ups_by_hash.values_mut() {
                if step_up.user_id == *user_id && step_up.revoked_at.is_none() {
                    step_up.revoked_at = Some(now);
                }
            }
            if let Some(kv_g) = kv_guard.as_mut() {
                delete_edit_leases_for_user_mem(kv_g, user_id);
            }
        }

        Ok(StatusTransitionResult {
            status: new_status,
            revoked_sessions,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn create_session(
        &self,
        session: SessionRecord,
        expected_credentials_version: i64,
        limits: SessionCreationLimits,
    ) -> Result<(), ServerError> {
        // Strict InMemory Lock DAG: acquire KeyVault.write() BEFORE Identity.write()
        // so evicted-session edit leases are cascade-released atomically with zero lock inversion.
        let kv_state = self.linked_key_vault_state();
        let mut kv_guard = match kv_state.as_ref() {
            Some(kv) => Some(kv.write().await),
            None => None,
        };
        let mut guard = self.state.write().await;
        let account = guard
            .accounts_by_id
            .get(session.user_id.as_str())
            .ok_or(ServerError::InvalidCredentials)?;
        if account.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }
        if account.credentials_version != expected_credentials_version {
            return Err(ServerError::InvalidCredentials);
        }

        let user_id = session.user_id.clone();
        let now = session.created_at;
        let max_active = limits.max_active_per_user.max(1);
        let max_retained = limits.max_retained_per_user.max(max_active);
        let keep_existing_active = max_active - 1;
        let keep_existing_retained = max_retained - 1;

        // Step 1: Revoke oldest active sessions beyond keep_existing_active and their step-ups.
        let mut active: Vec<(DateTime<Utc>, Uuid)> = guard
            .sessions_by_id
            .values()
            .filter(|s| {
                s.user_id == user_id && s.revoked_at.is_none() && s.refresh_expires_at > now
            })
            .map(|s| (s.created_at, s.session_id))
            .collect();
        active.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        let mut evicted_devices: HashSet<DeviceId> = HashSet::new();
        if active.len() > keep_existing_active {
            let to_revoke: HashSet<Uuid> = active[keep_existing_active..]
                .iter()
                .map(|(_, sid)| *sid)
                .collect();
            for sid in &to_revoke {
                if let Some(existing) = guard.sessions_by_id.get_mut(sid)
                    && existing.revoked_at.is_none()
                {
                    existing.revoked_at = Some(now);
                    if let Some(ref dev_id) = existing.device_id {
                        evicted_devices.insert(dev_id.clone());
                    }
                }
            }
            for step_up in guard.step_ups_by_hash.values_mut() {
                if to_revoke.contains(&step_up.session_id) && step_up.revoked_at.is_none() {
                    step_up.revoked_at = Some(now);
                }
            }
        }

        // Step 2: Delete oldest inactive sessions beyond keep_existing_retained,
        // mirroring PostgreSQL ON DELETE CASCADE / ON DELETE SET NULL semantics.
        let mut all_user_sessions: Vec<(u8, DateTime<Utc>, Uuid)> = guard
            .sessions_by_id
            .values()
            .filter(|s| s.user_id == user_id)
            .map(|s| {
                let is_inactive = u8::from(!(s.revoked_at.is_none() && s.refresh_expires_at > now));
                (is_inactive, s.created_at, s.session_id)
            })
            .collect();
        all_user_sessions.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });

        if all_user_sessions.len() > keep_existing_retained {
            let to_delete: HashSet<Uuid> = all_user_sessions[keep_existing_retained..]
                .iter()
                .map(|(_, _, sid)| *sid)
                .collect();
            for sid in &to_delete {
                guard.sessions_by_id.remove(sid);
            }
            guard
                .step_ups_by_hash
                .retain(|_, su| !to_delete.contains(&su.session_id));
            if let Some(totp) = guard.totp_by_user.get_mut(user_id.as_str())
                && totp
                    .enrolled_by_session_id
                    .is_some_and(|sid| to_delete.contains(&sid))
            {
                totp.enrolled_by_session_id = None;
            }
        }

        guard.sessions_by_id.insert(session.session_id, session);

        if let Some(kv_g) = kv_guard.as_mut() {
            for dev_id in evicted_devices {
                let has_other_active = guard.sessions_by_id.values().any(|s| {
                    s.user_id == user_id
                        && s.device_id.as_ref() == Some(&dev_id)
                        && s.revoked_at.is_none()
                        && s.access_expires_at > now
                });
                if !has_other_active {
                    delete_edit_leases_for_user_device_mem(kv_g, &user_id, &dev_id);
                }
            }
        }
        Ok(())
    }

    async fn find_session_by_access_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .sessions_by_id
            .values()
            .find(|s| s.access_token_hash == *token_hash)
            .cloned())
    }

    async fn find_session_by_refresh_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .sessions_by_id
            .values()
            .find(|s| s.refresh_token_hash == *token_hash)
            .cloned())
    }

    async fn rotate_session_tokens(&self, rotation: SessionRotation) -> Result<(), ServerError> {
        let mut guard = self.state.write().await;
        let session = guard
            .sessions_by_id
            .get_mut(&rotation.session_id)
            .ok_or(ServerError::SessionInvalid)?;
        if session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        let hash_matches: bool = session
            .refresh_token_hash
            .as_slice()
            .ct_eq(rotation.expected_refresh_hash.as_slice())
            .into();
        if !hash_matches {
            return Err(ServerError::SessionInvalid);
        }
        if rotation.require_unbound && session.device_id.is_some() {
            return Err(ServerError::DpopProofMissing);
        }
        session.access_token_hash = rotation.new_access_hash;
        session.refresh_token_hash = rotation.new_refresh_hash;
        session.access_expires_at = rotation.new_access_expires_at;
        session.refresh_expires_at = rotation.new_refresh_expires_at;
        session.last_refreshed_at = Some(rotation.now);
        Ok(())
    }

    async fn revoke_session(
        &self,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        // Strict InMemory Lock DAG: acquire KeyVault.write() BEFORE Identity.write()
        // so bound-device edit leases are released atomically with zero lock inversion.
        let kv_state = self.linked_key_vault_state();
        let mut kv_guard = match kv_state.as_ref() {
            Some(kv) => Some(kv.write().await),
            None => None,
        };
        let mut guard = self.state.write().await;
        let mut revoked_bound: Option<(UserId, DeviceId)> = None;
        if let Some(session) = guard.sessions_by_id.get_mut(&session_id)
            && session.revoked_at.is_none()
        {
            session.revoked_at = Some(now);
            if let Some(ref dev_id) = session.device_id {
                revoked_bound = Some((session.user_id.clone(), dev_id.clone()));
            }
        }
        for step_up in guard.step_ups_by_hash.values_mut() {
            if step_up.session_id == session_id && step_up.revoked_at.is_none() {
                step_up.revoked_at = Some(now);
            }
        }
        if let (Some(kv_g), Some((user_id, device_id))) = (kv_guard.as_mut(), revoked_bound) {
            let has_other_active_session = guard.sessions_by_id.values().any(|s| {
                s.session_id != session_id
                    && s.user_id == user_id
                    && s.device_id.as_ref() == Some(&device_id)
                    && s.revoked_at.is_none()
                    && s.access_expires_at > now
            });
            if !has_other_active_session {
                delete_edit_leases_for_user_device_mem(kv_g, &user_id, &device_id);
            }
        }
        Ok(())
    }

    async fn bind_session_device(
        &self,
        session_id: Uuid,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<(), ServerError> {
        // ADR-005 §3.3.3 & §3.4.1 parity with PostgreSQL:
        // Acquire Level 4 (`key_vault` read) strictly BEFORE Level 5 (`identity` write)
        // and atomically verify the device exists, belongs to `user_id`, and is `Active`.
        let kv_state = self.linked_key_vault_state();
        let _kv_guard = if let Some(ref kv) = kv_state {
            let guard = kv.read().await;
            let device = guard
                .devices
                .get(device_id.as_str())
                .ok_or(ServerError::DpopDeviceRevoked)?;
            if device.user_id != *user_id || device.status != DeviceKeyStatus::Active {
                return Err(ServerError::DpopDeviceRevoked);
            }
            Some(guard)
        } else {
            None
        };

        let mut guard = self.state.write().await;
        let session = guard
            .sessions_by_id
            .get_mut(&session_id)
            .ok_or(ServerError::SessionInvalid)?;
        if session.user_id != *user_id {
            return Err(ServerError::SessionInvalid);
        }
        if session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        match session.device_id.as_ref() {
            None => {
                session.device_id = Some(device_id.clone());
                Ok(())
            }
            Some(existing) if existing == device_id => Ok(()),
            Some(_) => Err(ServerError::DpopSessionDeviceMismatch),
        }
    }

    async fn revoke_sessions_for_device(
        &self,
        device_id: &DeviceId,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        // Maintain strict KeyVault.write() -> Identity.write() DAG order so device-bound
        // sessions and document edit leases are released atomically.
        let kv_state = self.linked_key_vault_state();
        let owner_user_id = if let Some(ref kv) = kv_state {
            let mut kv_guard = kv.write().await;
            let Some(dev) = kv_guard.devices.get(device_id.as_str()) else {
                return Ok(0);
            };
            let owner = dev.user_id.clone();
            let mut id_guard = self.state.write().await;
            let revoked =
                revoke_device_sessions_in_memory(&mut id_guard, Some(&owner), device_id, now);
            delete_edit_leases_for_user_device_mem(&mut kv_guard, &owner, device_id);
            return Ok(revoked);
        } else {
            None
        };
        let mut guard = self.state.write().await;
        Ok(revoke_device_sessions_in_memory(
            &mut guard,
            owner_user_id.as_ref(),
            device_id,
            now,
        ))
    }

    async fn upsert_totp_enrollment(
        &self,
        mut record: TotpEnrollmentRecord,
        expected_credentials_version: i64,
        now: DateTime<Utc>,
    ) -> Result<i64, ServerError> {
        if record.confirmed {
            return Err(ServerError::BadRequest {
                code: "INVALID_TOTP_ENROLLMENT_STATE",
                message: "upsert_totp_enrollment only accepts pending unconfirmed enrollments"
                    .to_owned(),
            });
        }
        let session_id = record
            .enrolled_by_session_id
            .ok_or(ServerError::SessionInvalid)?;

        let mut guard = self.state.write().await;

        let account = guard
            .accounts_by_id
            .get(record.user_id.as_str())
            .ok_or(ServerError::SessionInvalid)?;
        if account.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }
        if account.credentials_version != expected_credentials_version {
            return Err(ServerError::Conflict {
                code: "CREDENTIALS_CONFLICT",
                message:
                    "account credentials were modified concurrently; retry with current credentials"
                        .to_owned(),
            });
        }

        let session = guard
            .sessions_by_id
            .get(&session_id)
            .ok_or(ServerError::SessionInvalid)?;
        if session.user_id != record.user_id {
            return Err(ServerError::SessionInvalid);
        }
        if session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        if now >= session.access_expires_at {
            return Err(ServerError::SessionExpired);
        }

        let next_gen = if let Some(existing) = guard.totp_by_user.get(record.user_id.as_str()) {
            if existing.confirmed {
                return Err(ServerError::Conflict {
                    code: "TOTP_ALREADY_ENROLLED",
                    message: "TOTP MFA is already enrolled and confirmed for this account"
                        .to_owned(),
                });
            }
            existing
                .enrollment_generation
                .checked_add(1)
                .ok_or_else(|| {
                    ServerError::Internal("totp enrollment_generation overflow".to_owned())
                })?
        } else {
            1
        };

        record.enrollment_generation = next_gen;
        record.confirmed = false;
        record.confirmed_at = None;
        record.last_used_time_step = None;
        record.failed_attempts = 0;
        record.window_started_at = None;
        record.locked_until = None;

        guard
            .totp_by_user
            .insert(record.user_id.as_str().to_owned(), record);
        Ok(next_gen)
    }

    async fn find_totp_enrollment(
        &self,
        user_id: &UserId,
    ) -> Result<Option<TotpEnrollmentRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard.totp_by_user.get(user_id.as_str()).cloned())
    }

    async fn record_totp_success(
        &self,
        user_id: &UserId,
        expected_enrollment_generation: i64,
        expected_confirm_session_id: Option<Uuid>,
        time_step: i64,
        confirm: bool,
        now: DateTime<Utc>,
    ) -> Result<TotpCommitOutcome, ServerError> {
        let mut guard = self.state.write().await;
        if let Some(account) = guard.accounts_by_id.get(user_id.as_str())
            && account.status != AccountStatus::Active
        {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }
        let record = guard
            .totp_by_user
            .get_mut(user_id.as_str())
            .ok_or(ServerError::TotpEnrollmentRequired)?;

        if record.enrollment_generation != expected_enrollment_generation {
            return Ok(TotpCommitOutcome::EnrollmentChanged);
        }

        if confirm {
            if record.confirmed {
                return Ok(TotpCommitOutcome::AlreadyConfirmed);
            }
            if expected_confirm_session_id.is_none()
                || record.enrolled_by_session_id != expected_confirm_session_id
            {
                return Ok(TotpCommitOutcome::PendingSessionMismatch);
            }
            if record.pending_expires_at.is_none_or(|exp| now >= exp) {
                return Ok(TotpCommitOutcome::PendingExpired);
            }
        } else if !record.confirmed {
            return Ok(TotpCommitOutcome::EnrollmentChanged);
        }

        if let Some(locked_until) = record.locked_until
            && locked_until > now
        {
            let remaining = (locked_until - now).num_seconds().max(1);
            return Ok(TotpCommitOutcome::RateLimited {
                retry_after_secs: u64::try_from(remaining).unwrap_or(1),
            });
        }

        if let Some(last) = record.last_used_time_step
            && time_step <= last
        {
            return Ok(TotpCommitOutcome::ReplayDetected);
        }

        record.last_used_time_step = Some(time_step);
        record.updated_at = now;
        if confirm {
            record.confirmed = true;
            if record.confirmed_at.is_none() {
                record.confirmed_at = Some(now);
            }
            record.enrolled_by_session_id = None;
            record.pending_expires_at = None;
        }
        record.failed_attempts = 0;
        record.window_started_at = None;
        record.locked_until = None;
        Ok(TotpCommitOutcome::Accepted)
    }

    async fn record_totp_failure(
        &self,
        user_id: &UserId,
        expected_enrollment_generation: i64,
        now: DateTime<Utc>,
        max_attempts: u32,
        window_secs: i64,
    ) -> Result<TotpRateLimitState, ServerError> {
        let mut guard = self.state.write().await;
        let record = guard
            .totp_by_user
            .get_mut(user_id.as_str())
            .ok_or(ServerError::TotpEnrollmentRequired)?;

        if record.enrollment_generation != expected_enrollment_generation {
            return Ok(TotpRateLimitState::EnrollmentChanged);
        }

        let outcome = apply_rate_limit_failure(record, now, max_attempts, window_secs);
        record.updated_at = now;
        Ok(outcome)
    }

    async fn create_step_up_assertion(&self, record: StepUpRecord) -> Result<(), ServerError> {
        let mut guard = self.state.write().await;
        guard.step_ups_by_hash.insert(record.token_hash, record);
        Ok(())
    }

    async fn find_step_up_by_token_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<StepUpRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard.step_ups_by_hash.get(token_hash).cloned())
    }
}

fn apply_rate_limit_failure(
    record: &mut TotpEnrollmentRecord,
    now: DateTime<Utc>,
    max_attempts: u32,
    window_secs: i64,
) -> TotpRateLimitState {
    if let Some(locked_until) = record.locked_until
        && locked_until > now
    {
        let remaining = (locked_until - now).num_seconds().max(1);
        return TotpRateLimitState::Locked {
            retry_after_secs: u64::try_from(remaining).unwrap_or(1),
        };
    }

    let window_duration = TimeDelta::seconds(window_secs);
    let reset_window = record
        .window_started_at
        .is_none_or(|started| now - started >= window_duration);

    if reset_window {
        record.window_started_at = Some(now);
        record.failed_attempts = 1;
        record.locked_until = None;
    } else {
        record.failed_attempts = record.failed_attempts.saturating_add(1);
    }

    let failed_u32 = u32::try_from(record.failed_attempts).unwrap_or(u32::MAX);
    if failed_u32 >= max_attempts {
        record.locked_until = Some(now + window_duration);
        TotpRateLimitState::Locked {
            retry_after_secs: u64::try_from(window_secs.max(1)).unwrap_or(1),
        }
    } else {
        TotpRateLimitState::NotLocked {
            failed_attempts: failed_u32,
        }
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL Identity Store (SQLx + Embedded Migrations)
// ---------------------------------------------------------------------------

const MIGRATION_0001_SQL: &str = include_str!("../migrations/0001_identity_and_totp.sql");
const MIGRATION_0002_SQL: &str = include_str!("../migrations/0002_policy_and_key_vault.sql");
const MIGRATION_0003_SQL: &str = include_str!("../migrations/0003_ephemeral_exchange_sessions.sql");
const MIGRATION_0004_SQL: &str = include_str!("../migrations/0004_device_hardware_isolation.sql");
const MIGRATION_0005_SQL: &str = include_str!("../migrations/0005_workspace_wrapped_file_keys.sql");
const MIGRATION_0006_SQL: &str =
    include_str!("../migrations/0006_workspace_wrapped_deks_non_manifest_check.sql");
const MIGRATION_0007_SQL: &str = include_str!("../migrations/0007_post_quantum_hybrid_kem.sql");
const MIGRATION_0008_SQL: &str =
    include_str!("../migrations/0008_totp_enrollment_generation_and_bounds.sql");
const MIGRATION_0009_SQL: &str =
    include_str!("../migrations/0009_wrapped_envelopes_epoch_posture_index.sql");
const MIGRATION_0010_SQL: &str =
    include_str!("../migrations/0010_dpop_and_session_device_binding.sql");
const MIGRATION_0011_SQL: &str =
    include_str!("../migrations/0011_stale_wkek_epoch_enforcement.sql");
const MIGRATION_0012_SQL: &str =
    include_str!("../migrations/0012_signed_rosters_and_workspace_authority.sql");
const MIGRATION_0013_SQL: &str =
    include_str!("../migrations/0013_blob_commitments_and_audit_checkpoints.sql");
const MIGRATION_0014_SQL: &str = include_str!("../migrations/0014_document_edit_leases.sql");

/// Bounded retry cap for TOCTOU fixed-point workspace manifest discovery loops in
/// `revoke_device_key`, `revoke_all_user_keys`, `revoke_account_and_all_keys`,
/// `append_device_roster_statement`, and `reset_account_root_identity` (ADR-005 §3.4.1).
const MAX_STALE_WKEK_DISCOVERY_RETRIES: usize = 16;

const EMBEDDED_MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "0001_identity_and_totp", MIGRATION_0001_SQL),
    (2, "0002_policy_and_key_vault", MIGRATION_0002_SQL),
    (3, "0003_ephemeral_exchange_sessions", MIGRATION_0003_SQL),
    (4, "0004_device_hardware_isolation", MIGRATION_0004_SQL),
    (5, "0005_workspace_wrapped_file_keys", MIGRATION_0005_SQL),
    (
        6,
        "0006_workspace_wrapped_deks_non_manifest_check",
        MIGRATION_0006_SQL,
    ),
    (7, "0007_post_quantum_hybrid_kem", MIGRATION_0007_SQL),
    (
        8,
        "0008_totp_enrollment_generation_and_bounds",
        MIGRATION_0008_SQL,
    ),
    (
        9,
        "0009_wrapped_envelopes_epoch_posture_index",
        MIGRATION_0009_SQL,
    ),
    (
        10,
        "0010_dpop_and_session_device_binding",
        MIGRATION_0010_SQL,
    ),
    (11, "0011_stale_wkek_epoch_enforcement", MIGRATION_0011_SQL),
    (
        12,
        "0012_signed_rosters_and_workspace_authority",
        MIGRATION_0012_SQL,
    ),
    (
        13,
        "0013_blob_commitments_and_audit_checkpoints",
        MIGRATION_0013_SQL,
    ),
    (14, "0014_document_edit_leases", MIGRATION_0014_SQL),
];

/// Canonical 22-column projection for every `SELECT` and `RETURNING` clause passed to
/// `parse_opaque_resource_row` (prevents column drift across all `opaque_resources` queries).
macro_rules! opaque_resource_select_cols {
    () => {
        "workspace_id, resource_id, current_blob_id, current_key_version, \
         classification_tags_json::text AS classification_tags_json, \
         created_by, created_at, updated_at, \
         wkek_epoch_status, wkek_stale_reason, wkek_stale_since, \
         current_blob_sha256, prev_blob_sha256, current_revision, \
         commitment_authority_seq, commitment_signer_user_id, \
         commitment_signer_root_generation, commitment_signer_roster_seq, \
         commitment_signer_device_id, commitment_signature_algorithm, \
         commitment_signature, commitment_pq_signature"
    };
}

/// Fixed PostgreSQL advisory transaction lock key serializing startup migrations
/// across concurrent `veil-server` replicas.
const MIGRATION_ADVISORY_LOCK_KEY: i64 = 7_423_891_001;

/// Fixed PostgreSQL advisory transaction lock key serializing initial admin bootstrap.
const ADMIN_BOOTSTRAP_ADVISORY_LOCK_KEY: i64 = 7_423_891_002;

/// Fixed PostgreSQL advisory transaction lock key serializing tamper-evident audit chain appends.
const AUDIT_LOG_ADVISORY_LOCK_KEY: i64 = 7_423_891_003;

/// Fixed PostgreSQL advisory transaction lock key serializing bounded
/// ephemeral key-exchange session admission across concurrent replicas.
const EXCHANGE_SESSION_ADVISORY_LOCK_KEY: i64 = 7_423_891_004;

/// Deterministically maps a `workspace_id` to a 64-bit PostgreSQL advisory transaction
/// lock key (`pg_advisory_xact_lock(bigint)`) using domain-separated SHA-256
/// (`SHA-256("veil:workspace_role_lock:v1\0" || workspace_id)`).
fn workspace_role_lock_key(workspace_id: &WorkspaceId) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"veil:workspace_role_lock:v1\0");
    hasher.update(workspace_id.as_str().as_bytes());
    let digest = hasher.finalize();
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Validates under a held store/row lock that `new_key_version` is strictly the
/// exact checked successor (`current_ver + 1`) representable in PostgreSQL `INTEGER`
/// (`<= i32::MAX`) so neither manifests nor documents can jump or overflow versions.
fn validate_exact_next_key_version(
    current_ver: u32,
    new_key_version: u32,
    is_manifest: bool,
) -> Result<(), ServerError> {
    if new_key_version <= current_ver {
        return Err(ServerError::Conflict {
            code: "KEY_VERSION_ROLLBACK",
            message: format!(
                "rotation target key_version {new_key_version} must be strictly greater than current version {current_ver}"
            ),
        });
    }
    let Some(expected_next) = current_ver
        .checked_add(1)
        .filter(|&v| i32::try_from(v).is_ok())
    else {
        return Err(ServerError::Conflict {
            code: "KEY_VERSION_EXHAUSTED",
            message: format!(
                "key_version counter exhausted at current version {current_ver}; cannot advance further"
            ),
        });
    };
    if new_key_version != expected_next {
        return Err(ServerError::Conflict {
            code: if is_manifest {
                "INVALID_WK_VERSION_STEP"
            } else {
                "INVALID_KEY_VERSION_STEP"
            },
            message: if is_manifest {
                format!(
                    "workspace manifest WKEK rotation must increment strictly by 1 (expected {expected_next}, got {new_key_version})"
                )
            } else {
                format!(
                    "resource key rotation must increment strictly by 1 (expected {expected_next}, got {new_key_version})"
                )
            },
        });
    }
    Ok(())
}

/// Production PostgreSQL [`IdentityStore`] backed by `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresIdentityStore {
    pool: PgPool,
}

impl PostgresIdentityStore {
    /// Wraps an existing `sqlx::PgPool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Runs all embedded SQL migrations from `crates/veil-server/migrations/`
    /// inside an advisory-locked PostgreSQL transaction tracked in
    /// `_veil_schema_migrations` so concurrent multi-replica startups never collide.
    pub async fn migrate(&self) -> Result<(), ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin migration tx", &err))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("acquire migration advisory lock", &err))?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS _veil_schema_migrations (\
                 version BIGINT PRIMARY KEY, \
                 name TEXT NOT NULL, \
                 applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\
             )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("create _veil_schema_migrations", &err))?;

        for &(version, name, sql) in EMBEDDED_MIGRATIONS {
            let already_applied =
                sqlx::query("SELECT 1 FROM _veil_schema_migrations WHERE version = $1")
                    .bind(version)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|err| map_sqlx_err("check migration version", &err))?
                    .is_some();

            if already_applied {
                continue;
            }

            for stmt in split_sql_statements(sql) {
                sqlx::query(&stmt)
                    .execute(&mut *tx)
                    .await
                    .map_err(|err| map_sqlx_err("execute migration statement", &err))?;
            }

            sqlx::query("INSERT INTO _veil_schema_migrations (version, name) VALUES ($1, $2)")
                .bind(version)
                .bind(name)
                .execute(&mut *tx)
                .await
                .map_err(|err| map_sqlx_err("record applied migration", &err))?;
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit migration tx", &err))?;

        Ok(())
    }

    /// Returns a reference to the underlying `PgPool`.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn split_sql_statements(script: &str) -> Vec<String> {
    let cleaned: String = script
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");

    cleaned
        .split(';')
        .map(str::trim)
        .filter(|stmt| !stmt.is_empty())
        .map(str::to_owned)
        .collect()
}

fn map_sqlx_err(context: &'static str, err: &sqlx::Error) -> ServerError {
    if let sqlx::Error::Database(db_err) = err
        && db_err.code().as_deref() == Some("23505")
        && db_err.constraint() == Some("accounts_username_key")
    {
        return ServerError::Conflict {
            code: "USERNAME_TAKEN",
            message: "username is already registered".to_owned(),
        };
    }
    ServerError::Internal(format!("{context}: {err}"))
}

fn bytes_to_array<const N: usize>(
    bytes: &[u8],
    field: &'static str,
) -> Result<[u8; N], ServerError> {
    bytes
        .try_into()
        .map_err(|_| ServerError::Internal(format!("invalid {field} byte length in database")))
}

fn parse_account_row(row: &sqlx::postgres::PgRow) -> Result<AccountRecord, ServerError> {
    let raw_user_id: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read account.user_id", &e))?;
    let user_id = UserId::new(raw_user_id)?;
    let raw_role: String = row
        .try_get("role")
        .map_err(|e| map_sqlx_err("read account.role", &e))?;
    let raw_status: String = row
        .try_get("status")
        .map_err(|e| map_sqlx_err("read account.status", &e))?;

    Ok(AccountRecord {
        user_id,
        username: row
            .try_get("username")
            .map_err(|e| map_sqlx_err("read account.username", &e))?,
        password_hash: row
            .try_get("password_hash")
            .map_err(|e| map_sqlx_err("read account.password_hash", &e))?,
        role: AccountRole::from_db_str(&raw_role)?,
        status: AccountStatus::from_db_str(&raw_status)?,
        credentials_version: row
            .try_get("credentials_version")
            .map_err(|e| map_sqlx_err("read account.credentials_version", &e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("read account.created_at", &e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_err("read account.updated_at", &e))?,
        status_changed_at: row
            .try_get("status_changed_at")
            .map_err(|e| map_sqlx_err("read account.status_changed_at", &e))?,
    })
}

fn parse_session_row(row: &sqlx::postgres::PgRow) -> Result<SessionRecord, ServerError> {
    let raw_user_id: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read session.user_id", &e))?;
    let raw_device_id: Option<String> = row
        .try_get("device_id")
        .map_err(|e| map_sqlx_err("read session.device_id", &e))?;
    let device_id = raw_device_id.map(DeviceId::new).transpose()?;
    let access_vec: Vec<u8> = row
        .try_get("access_token_hash")
        .map_err(|e| map_sqlx_err("read session.access_token_hash", &e))?;
    let refresh_vec: Vec<u8> = row
        .try_get("refresh_token_hash")
        .map_err(|e| map_sqlx_err("read session.refresh_token_hash", &e))?;

    Ok(SessionRecord {
        session_id: row
            .try_get("session_id")
            .map_err(|e| map_sqlx_err("read session.session_id", &e))?,
        user_id: UserId::new(raw_user_id)?,
        device_id,
        access_token_hash: bytes_to_array(&access_vec, "access_token_hash")?,
        refresh_token_hash: bytes_to_array(&refresh_vec, "refresh_token_hash")?,
        access_expires_at: row
            .try_get("access_expires_at")
            .map_err(|e| map_sqlx_err("read session.access_expires_at", &e))?,
        refresh_expires_at: row
            .try_get("refresh_expires_at")
            .map_err(|e| map_sqlx_err("read session.refresh_expires_at", &e))?,
        revoked_at: row
            .try_get("revoked_at")
            .map_err(|e| map_sqlx_err("read session.revoked_at", &e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("read session.created_at", &e))?,
        last_refreshed_at: row
            .try_get("last_refreshed_at")
            .map_err(|e| map_sqlx_err("read session.last_refreshed_at", &e))?,
    })
}

fn parse_totp_row(row: &sqlx::postgres::PgRow) -> Result<TotpEnrollmentRecord, ServerError> {
    let raw_user_id: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read totp.user_id", &e))?;
    let nonce_vec: Vec<u8> = row
        .try_get("seed_nonce")
        .map_err(|e| map_sqlx_err("read totp.seed_nonce", &e))?;

    Ok(TotpEnrollmentRecord {
        user_id: UserId::new(raw_user_id)?,
        encrypted_seed: row
            .try_get("encrypted_seed")
            .map_err(|e| map_sqlx_err("read totp.encrypted_seed", &e))?,
        seed_nonce: bytes_to_array(&nonce_vec, "seed_nonce")?,
        key_version: row
            .try_get("key_version")
            .map_err(|e| map_sqlx_err("read totp.key_version", &e))?,
        enrollment_generation: row
            .try_get("enrollment_generation")
            .map_err(|e| map_sqlx_err("read totp.enrollment_generation", &e))?,
        confirmed: row
            .try_get("confirmed")
            .map_err(|e| map_sqlx_err("read totp.confirmed", &e))?,
        last_used_time_step: row
            .try_get("last_used_time_step")
            .map_err(|e| map_sqlx_err("read totp.last_used_time_step", &e))?,
        failed_attempts: row
            .try_get("failed_attempts")
            .map_err(|e| map_sqlx_err("read totp.failed_attempts", &e))?,
        window_started_at: row
            .try_get("window_started_at")
            .map_err(|e| map_sqlx_err("read totp.window_started_at", &e))?,
        locked_until: row
            .try_get("locked_until")
            .map_err(|e| map_sqlx_err("read totp.locked_until", &e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("read totp.created_at", &e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_err("read totp.updated_at", &e))?,
        confirmed_at: row
            .try_get("confirmed_at")
            .map_err(|e| map_sqlx_err("read totp.confirmed_at", &e))?,
        enrolled_by_session_id: row
            .try_get("enrolled_by_session_id")
            .map_err(|e| map_sqlx_err("read totp.enrolled_by_session_id", &e))?,
        pending_expires_at: row
            .try_get("pending_expires_at")
            .map_err(|e| map_sqlx_err("read totp.pending_expires_at", &e))?,
    })
}

fn parse_step_up_row(row: &sqlx::postgres::PgRow) -> Result<StepUpRecord, ServerError> {
    let raw_user_id: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read step_up.user_id", &e))?;
    let hash_vec: Vec<u8> = row
        .try_get("token_hash")
        .map_err(|e| map_sqlx_err("read step_up.token_hash", &e))?;

    Ok(StepUpRecord {
        assertion_id: row
            .try_get("assertion_id")
            .map_err(|e| map_sqlx_err("read step_up.assertion_id", &e))?,
        session_id: row
            .try_get("session_id")
            .map_err(|e| map_sqlx_err("read step_up.session_id", &e))?,
        user_id: UserId::new(raw_user_id)?,
        token_hash: bytes_to_array(&hash_vec, "token_hash")?,
        verified_time_step: row
            .try_get("verified_time_step")
            .map_err(|e| map_sqlx_err("read step_up.verified_time_step", &e))?,
        issued_at: row
            .try_get("issued_at")
            .map_err(|e| map_sqlx_err("read step_up.issued_at", &e))?,
        expires_at: row
            .try_get("expires_at")
            .map_err(|e| map_sqlx_err("read step_up.expires_at", &e))?,
        revoked_at: row
            .try_get("revoked_at")
            .map_err(|e| map_sqlx_err("read step_up.revoked_at", &e))?,
    })
}

#[async_trait]
impl IdentityStore for PostgresIdentityStore {
    async fn create_account(&self, account: AccountRecord) -> Result<(), ServerError> {
        sqlx::query(
            "INSERT INTO accounts \
             (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at, status_changed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(account.user_id.as_str())
        .bind(&account.username)
        .bind(&account.password_hash)
        .bind(account.role.as_db_str())
        .bind(account.status.as_db_str())
        .bind(account.credentials_version)
        .bind(account.created_at)
        .bind(account.updated_at)
        .bind(account.status_changed_at)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("create_account", &err))?;
        Ok(())
    }

    async fn create_initial_admin(&self, account: AccountRecord) -> Result<(), ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin create_initial_admin tx", &err))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ADMIN_BOOTSTRAP_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("acquire admin bootstrap advisory lock", &err))?;

        let admin_exists = sqlx::query("SELECT 1 FROM accounts WHERE role = 'admin' LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("check existing admin", &err))?
            .is_some();

        if admin_exists {
            return Err(ServerError::Conflict {
                code: "ADMIN_ALREADY_BOOTSTRAPPED",
                message: "initial administrator account has already been bootstrapped".to_owned(),
            });
        }

        sqlx::query(
            "INSERT INTO accounts \
             (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at, status_changed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(account.user_id.as_str())
        .bind(&account.username)
        .bind(&account.password_hash)
        .bind(account.role.as_db_str())
        .bind(account.status.as_db_str())
        .bind(account.credentials_version)
        .bind(account.created_at)
        .bind(account.updated_at)
        .bind(account.status_changed_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("create_initial_admin", &err))?;

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit create_initial_admin tx", &err))?;
        Ok(())
    }

    async fn find_account_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AccountRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT user_id, username, password_hash, role, status, credentials_version, \
             created_at, updated_at, status_changed_at \
             FROM accounts WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("find_account_by_username", &err))?;

        row.as_ref().map(parse_account_row).transpose()
    }

    async fn find_account_by_id(
        &self,
        user_id: &UserId,
    ) -> Result<Option<AccountRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT user_id, username, password_hash, role, status, credentials_version, \
             created_at, updated_at, status_changed_at \
             FROM accounts WHERE user_id = $1",
        )
        .bind(user_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("find_account_by_id", &err))?;

        row.as_ref().map(parse_account_row).transpose()
    }

    #[allow(clippy::too_many_lines)]
    async fn rotate_password_hash(
        &self,
        rotation: PasswordRotation,
    ) -> Result<(i64, u64), ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin rotate_password_hash tx", &err))?;

        let account_row = sqlx::query(
            "SELECT status, credentials_version \
             FROM accounts WHERE user_id = $1 FOR UPDATE",
        )
        .bind(rotation.user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock account for rotate_password_hash", &err))?
        .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;

        let raw_status: String = account_row
            .try_get("status")
            .map_err(|err| map_sqlx_err("read account.status", &err))?;
        let status = AccountStatus::from_db_str(&raw_status)?;
        if status != AccountStatus::Active {
            return Err(ServerError::AccountInactive { status });
        }
        let current_version: i64 = account_row
            .try_get("credentials_version")
            .map_err(|err| map_sqlx_err("read account.credentials_version", &err))?;
        if current_version != rotation.expected_credentials_version {
            return Err(ServerError::Conflict {
                code: "CREDENTIALS_CONFLICT",
                message:
                    "account credentials were modified concurrently; retry with current credentials"
                        .to_owned(),
            });
        }

        let session_row = sqlx::query(
            "SELECT user_id, device_id, revoked_at, access_expires_at \
             FROM sessions WHERE session_id = $1 FOR SHARE",
        )
        .bind(rotation.keep_session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock keep_session for rotate_password_hash", &err))?
        .ok_or(ServerError::SessionInvalid)?;

        let session_user_id: String = session_row
            .try_get("user_id")
            .map_err(|err| map_sqlx_err("read keep_session.user_id", &err))?;
        if session_user_id != rotation.user_id.as_str() {
            return Err(ServerError::SessionInvalid);
        }
        let keep_session_device_id: Option<String> = session_row
            .try_get("device_id")
            .map_err(|err| map_sqlx_err("read keep_session.device_id", &err))?;
        let session_revoked_at: Option<DateTime<Utc>> = session_row
            .try_get("revoked_at")
            .map_err(|err| map_sqlx_err("read keep_session.revoked_at", &err))?;
        if session_revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        let session_access_expires_at: DateTime<Utc> = session_row
            .try_get("access_expires_at")
            .map_err(|err| map_sqlx_err("read keep_session.access_expires_at", &err))?;
        if rotation.now >= session_access_expires_at {
            return Err(ServerError::SessionExpired);
        }

        let totp_confirmed: bool =
            sqlx::query("SELECT confirmed FROM totp_enrollments WHERE user_id = $1 FOR SHARE")
                .bind(rotation.user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| map_sqlx_err("lock totp enrollment for rotate_password_hash", &err))?
                .map(|row| {
                    row.try_get::<bool, _>("confirmed")
                        .map_err(|err| map_sqlx_err("read totp.confirmed", &err))
                })
                .transpose()?
                .unwrap_or(false);
        if totp_confirmed {
            let Some(assertion_id) = rotation.step_up_assertion_id else {
                return Err(ServerError::TotpStepUpRequired);
            };
            let step_up_row = sqlx::query(
                "SELECT user_id, session_id, expires_at, revoked_at \
                 FROM step_up_assertions WHERE assertion_id = $1 FOR SHARE",
            )
            .bind(assertion_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("lock step_up_assertion for rotate_password_hash", &err))?
            .ok_or(ServerError::TotpStepUpInvalid)?;

            let step_up_user_id: String = step_up_row
                .try_get("user_id")
                .map_err(|err| map_sqlx_err("read step_up.user_id", &err))?;
            let step_up_session_id: Uuid = step_up_row
                .try_get("session_id")
                .map_err(|err| map_sqlx_err("read step_up.session_id", &err))?;
            let step_up_revoked_at: Option<DateTime<Utc>> = step_up_row
                .try_get("revoked_at")
                .map_err(|err| map_sqlx_err("read step_up.revoked_at", &err))?;
            if step_up_user_id != rotation.user_id.as_str()
                || step_up_session_id != rotation.keep_session_id
                || step_up_revoked_at.is_some()
            {
                return Err(ServerError::TotpStepUpInvalid);
            }
            let step_up_expires_at: DateTime<Utc> = step_up_row
                .try_get("expires_at")
                .map_err(|err| map_sqlx_err("read step_up.expires_at", &err))?;
            if rotation.now >= step_up_expires_at {
                return Err(ServerError::TotpStepUpExpired);
            }
        }

        let row = sqlx::query(
            "UPDATE accounts \
             SET password_hash = $2, credentials_version = credentials_version + 1, updated_at = $3 \
             WHERE user_id = $1 \
               AND credentials_version = $4 \
               AND status = 'active' \
             RETURNING credentials_version",
        )
        .bind(rotation.user_id.as_str())
        .bind(&rotation.new_password_hash)
        .bind(rotation.now)
        .bind(rotation.expected_credentials_version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("update password_hash", &err))?
        .ok_or_else(|| ServerError::Conflict {
            code: "CREDENTIALS_CONFLICT",
            message:
                "account credentials were modified concurrently; retry with current credentials"
                    .to_owned(),
        })?;

        let version: i64 = row
            .try_get("credentials_version")
            .map_err(|err| map_sqlx_err("read credentials_version", &err))?;

        let revoked_session_rows = sqlx::query(
            "UPDATE sessions SET revoked_at = $3 \
             WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL \
             RETURNING device_id",
        )
        .bind(rotation.user_id.as_str())
        .bind(rotation.keep_session_id)
        .bind(rotation.now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke other sessions", &err))?;
        let revoked_sessions = u64::try_from(revoked_session_rows.len()).unwrap_or(u64::MAX);
        let mut revoked_device_set: BTreeSet<String> = BTreeSet::new();
        for srow in &revoked_session_rows {
            let dev_id: Option<String> = srow
                .try_get("device_id")
                .map_err(|err| map_sqlx_err("read revoked session device_id", &err))?;
            if let Some(dev_id) = dev_id
                && keep_session_device_id.as_deref() != Some(dev_id.as_str())
            {
                revoked_device_set.insert(dev_id);
            }
        }

        sqlx::query(
            "UPDATE step_up_assertions SET revoked_at = $3 \
             WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL",
        )
        .bind(rotation.user_id.as_str())
        .bind(rotation.keep_session_id)
        .bind(rotation.now)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke other step_up_assertions", &err))?;

        if !revoked_device_set.is_empty() {
            let revoked_dev_ids: Vec<String> = revoked_device_set.into_iter().collect();
            pg_delete_edit_leases_for_user_devices_tx(
                &mut tx,
                rotation.user_id.as_str(),
                &revoked_dev_ids,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit rotate_password_hash tx", &err))?;

        Ok((version, revoked_sessions))
    }

    async fn set_account_status(
        &self,
        user_id: &UserId,
        new_status: AccountStatus,
        now: DateTime<Utc>,
    ) -> Result<StatusTransitionResult, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin set_account_status tx", &err))?;

        let existing = sqlx::query("SELECT status FROM accounts WHERE user_id = $1 FOR UPDATE")
            .bind(user_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("lock account for status update", &err))?
            .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;

        let raw_status: String = existing
            .try_get("status")
            .map_err(|err| map_sqlx_err("read existing status", &err))?;
        let current_status = AccountStatus::from_db_str(&raw_status)?;

        if current_status == AccountStatus::Revoked && new_status != AccountStatus::Revoked {
            return Err(ServerError::Conflict {
                code: "ACCOUNT_PERMANENTLY_REVOKED",
                message: "permanently revoked accounts cannot be reactivated".to_owned(),
            });
        }

        sqlx::query(
            "UPDATE accounts SET status = $2, updated_at = $3, status_changed_at = $3 \
             WHERE user_id = $1",
        )
        .bind(user_id.as_str())
        .bind(new_status.as_db_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("update account status", &err))?;

        let mut revoked_sessions = 0u64;
        if new_status != AccountStatus::Active {
            revoked_sessions = sqlx::query(
                "UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("revoke user sessions", &err))?
            .rows_affected();

            sqlx::query(
                "UPDATE step_up_assertions SET revoked_at = $2 \
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("revoke user step_up_assertions", &err))?;

            // Level 5 (strictly after step_up_assertions): release all active edit leases
            // held by the suspended or revoked account.
            pg_delete_edit_leases_for_user_tx(&mut tx, user_id).await?;
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit set_account_status tx", &err))?;

        Ok(StatusTransitionResult {
            status: new_status,
            revoked_sessions,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn create_session(
        &self,
        session: SessionRecord,
        expected_credentials_version: i64,
        limits: SessionCreationLimits,
    ) -> Result<(), ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin create_session tx", &err))?;

        let account_row = sqlx::query(
            "SELECT status, credentials_version \
             FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE",
        )
        .bind(session.user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock account for create_session", &err))?
        .ok_or(ServerError::InvalidCredentials)?;

        let raw_status: String = account_row
            .try_get("status")
            .map_err(|err| map_sqlx_err("read account.status", &err))?;
        let status = AccountStatus::from_db_str(&raw_status)?;
        if status != AccountStatus::Active {
            return Err(ServerError::AccountInactive { status });
        }

        let current_version: i64 = account_row
            .try_get("credentials_version")
            .map_err(|err| map_sqlx_err("read account.credentials_version", &err))?;
        if current_version != expected_credentials_version {
            return Err(ServerError::InvalidCredentials);
        }

        let now = session.created_at;
        let max_active = limits.max_active_per_user.max(1);
        let max_retained = limits.max_retained_per_user.max(max_active);
        let keep_existing_active = i64::try_from(max_active - 1).unwrap_or(i64::MAX);
        let keep_existing_retained = i64::try_from(max_retained - 1).unwrap_or(i64::MAX);

        // Step 1: Revoke oldest active sessions beyond keep_existing_active and capture their
        // session_ids and bound device_ids for step-up + edit-lease cascade release.
        let revoked_rows = sqlx::query(
            "UPDATE sessions \
             SET revoked_at = $2 \
             WHERE session_id IN ( \
                 SELECT session_id \
                 FROM sessions \
                 WHERE user_id = $1 \
                   AND revoked_at IS NULL \
                   AND refresh_expires_at > $2 \
                 ORDER BY created_at DESC, session_id DESC \
                 OFFSET $3 \
             ) \
             RETURNING session_id, device_id",
        )
        .bind(session.user_id.as_str())
        .bind(now)
        .bind(keep_existing_active)
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("prune excess active sessions", &err))?;

        let mut revoked_session_ids: Vec<Uuid> = Vec::with_capacity(revoked_rows.len());
        let mut evicted_device_set: HashSet<String> = HashSet::new();
        for row in &revoked_rows {
            let sid: Uuid = row
                .try_get("session_id")
                .map_err(|err| map_sqlx_err("read evicted session_id", &err))?;
            revoked_session_ids.push(sid);
            let dev_id: Option<String> = row
                .try_get("device_id")
                .map_err(|err| map_sqlx_err("read evicted session device_id", &err))?;
            if let Some(dev) = dev_id {
                evicted_device_set.insert(dev);
            }
        }
        if !revoked_session_ids.is_empty() {
            sqlx::query(
                "UPDATE step_up_assertions \
                 SET revoked_at = $2 \
                 WHERE session_id = ANY($1) \
                   AND revoked_at IS NULL",
            )
            .bind(&revoked_session_ids)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("revoke evicted session step_up_assertions", &err))?;
        }

        // Step 2: Delete oldest inactive sessions beyond keep_existing_retained.
        // Active rows always sort first (0 < 1) and active_count <= keep_existing_active <= keep_existing_retained.
        sqlx::query(
            "DELETE FROM sessions \
             WHERE session_id IN ( \
                 SELECT session_id \
                 FROM sessions \
                 WHERE user_id = $1 \
                 ORDER BY \
                     CASE WHEN revoked_at IS NULL AND refresh_expires_at > $2 THEN 0 ELSE 1 END ASC, \
                     created_at DESC, \
                     session_id DESC \
                 OFFSET $3 \
             )",
        )
        .bind(session.user_id.as_str())
        .bind(now)
        .bind(keep_existing_retained)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("prune excess retained sessions", &err))?;

        sqlx::query(
            "INSERT INTO sessions \
             (session_id, user_id, device_id, access_token_hash, refresh_token_hash, access_expires_at, \
              refresh_expires_at, revoked_at, created_at, last_refreshed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(session.session_id)
        .bind(session.user_id.as_str())
        .bind(session.device_id.as_ref().map(DeviceId::as_str))
        .bind(session.access_token_hash.as_slice())
        .bind(session.refresh_token_hash.as_slice())
        .bind(session.access_expires_at)
        .bind(session.refresh_expires_at)
        .bind(session.revoked_at)
        .bind(session.created_at)
        .bind(session.last_refreshed_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("create_session", &err))?;

        // Step 3 (L5b): Cascade-delete edit leases for evicted devices that have no other
        // active session (`revoked_at IS NULL AND access_expires_at > now`) for this user.
        if !evicted_device_set.is_empty() {
            let candidate_devices: Vec<String> = evicted_device_set.into_iter().collect();
            let still_active_rows = sqlx::query(
                "SELECT DISTINCT device_id \
                 FROM sessions \
                 WHERE user_id = $1 \
                   AND device_id = ANY($2) \
                   AND revoked_at IS NULL \
                   AND access_expires_at > $3",
            )
            .bind(session.user_id.as_str())
            .bind(&candidate_devices)
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|err| {
                map_sqlx_err("check remaining active sessions for evicted devices", &err)
            })?;

            let mut still_active_devices: HashSet<String> =
                HashSet::with_capacity(still_active_rows.len());
            for row in &still_active_rows {
                let dev_id: Option<String> = row
                    .try_get("device_id")
                    .map_err(|err| map_sqlx_err("read still-active device_id", &err))?;
                if let Some(dev) = dev_id {
                    still_active_devices.insert(dev);
                }
            }
            let devices_to_release: Vec<String> = candidate_devices
                .into_iter()
                .filter(|dev| !still_active_devices.contains(dev))
                .collect();
            if !devices_to_release.is_empty() {
                pg_delete_edit_leases_for_user_devices_tx(
                    &mut tx,
                    session.user_id.as_str(),
                    &devices_to_release,
                )
                .await?;
            }
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit create_session tx", &err))?;
        Ok(())
    }

    async fn find_session_by_access_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT session_id, user_id, device_id, access_token_hash, refresh_token_hash, \
             access_expires_at, refresh_expires_at, revoked_at, created_at, last_refreshed_at \
             FROM sessions WHERE access_token_hash = $1",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("find_session_by_access_hash", &err))?;

        row.as_ref().map(parse_session_row).transpose()
    }

    async fn find_session_by_refresh_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT session_id, user_id, device_id, access_token_hash, refresh_token_hash, \
             access_expires_at, refresh_expires_at, revoked_at, created_at, last_refreshed_at \
             FROM sessions WHERE refresh_token_hash = $1",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("find_session_by_refresh_hash", &err))?;

        row.as_ref().map(parse_session_row).transpose()
    }

    async fn rotate_session_tokens(&self, rotation: SessionRotation) -> Result<(), ServerError> {
        let affected = sqlx::query(
            "UPDATE sessions \
             SET access_token_hash = $3, refresh_token_hash = $4, \
                 access_expires_at = $5, refresh_expires_at = $6, last_refreshed_at = $7 \
             WHERE session_id = $1 \
               AND refresh_token_hash = $2 \
               AND revoked_at IS NULL \
               AND (NOT $8 OR device_id IS NULL)",
        )
        .bind(rotation.session_id)
        .bind(rotation.expected_refresh_hash.as_slice())
        .bind(rotation.new_access_hash.as_slice())
        .bind(rotation.new_refresh_hash.as_slice())
        .bind(rotation.new_access_expires_at)
        .bind(rotation.new_refresh_expires_at)
        .bind(rotation.now)
        .bind(rotation.require_unbound)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("rotate_session_tokens", &err))?
        .rows_affected();

        if affected == 0 {
            if rotation.require_unbound
                && let Some(row) = sqlx::query(
                    "SELECT device_id, revoked_at, refresh_token_hash FROM sessions WHERE session_id = $1",
                )
                .bind(rotation.session_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| map_sqlx_err("inspect session after rotate_session_tokens", &err))?
            {
                let revoked_at: Option<DateTime<Utc>> = row
                    .try_get("revoked_at")
                    .map_err(|err| map_sqlx_err("read session revoked_at", &err))?;
                let device_id: Option<String> = row
                    .try_get("device_id")
                    .map_err(|err| map_sqlx_err("read session device_id", &err))?;
                let stored_hash: Vec<u8> = row
                    .try_get("refresh_token_hash")
                    .map_err(|err| map_sqlx_err("read session refresh_token_hash", &err))?;
                let hash_matches: bool = stored_hash.len() == 32
                    && stored_hash
                        .as_slice()
                        .ct_eq(rotation.expected_refresh_hash.as_slice())
                        .into();
                if revoked_at.is_none() && hash_matches && device_id.is_some() {
                    return Err(ServerError::DpopProofMissing);
                }
            }
            return Err(ServerError::SessionInvalid);
        }
        Ok(())
    }

    async fn revoke_session(
        &self,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin revoke_session tx", &err))?;

        let revoked_row = sqlx::query(
            "UPDATE sessions SET revoked_at = $2 \
             WHERE session_id = $1 AND revoked_at IS NULL \
             RETURNING user_id, device_id",
        )
        .bind(session_id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke session", &err))?;

        sqlx::query(
            "UPDATE step_up_assertions SET revoked_at = $2 \
             WHERE session_id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke session step_up_assertions", &err))?;

        if let Some(row) = revoked_row {
            let user_id: String = row
                .try_get("user_id")
                .map_err(|err| map_sqlx_err("read revoked session user_id", &err))?;
            let device_id: Option<String> = row
                .try_get("device_id")
                .map_err(|err| map_sqlx_err("read revoked session device_id", &err))?;
            if let Some(dev_id) = device_id {
                let has_other_active: bool = sqlx::query_scalar(
                    "SELECT EXISTS ( \
                         SELECT 1 \
                         FROM sessions \
                         WHERE user_id = $1 \
                           AND device_id = $2 \
                           AND session_id <> $3 \
                           AND revoked_at IS NULL \
                           AND access_expires_at > $4 \
                     )",
                )
                .bind(&user_id)
                .bind(&dev_id)
                .bind(session_id)
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| map_sqlx_err("check remaining active sessions on device", &err))?;
                if !has_other_active {
                    let dev_ids = [dev_id];
                    pg_delete_edit_leases_for_user_devices_tx(&mut tx, &user_id, &dev_ids).await?;
                }
            }
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit revoke_session tx", &err))?;
        Ok(())
    }

    async fn bind_session_device(
        &self,
        session_id: Uuid,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<(), ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin bind_session_device tx", &err))?;

        // ADR-005 §3.3.3 & §3.4.1 global lock hierarchy:
        // Acquire Level 4 (`device_public_keys FOR SHARE`) strictly BEFORE Level 5
        // (`UPDATE sessions`) so PostgreSQL's FK trigger never inverts lock order against
        // `revoke_device_key` / `revoke_all_user_keys`, and a concurrently revoked device
        // can never be bound to an active session.
        let device_row = sqlx::query(
            "SELECT user_id, status FROM device_public_keys WHERE device_id = $1 FOR SHARE",
        )
        .bind(device_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock device_public_keys for session binding", &err))?
        .ok_or(ServerError::DpopDeviceRevoked)?;

        let owner_user_id: String = device_row
            .try_get("user_id")
            .map_err(|err| map_sqlx_err("read device owner user_id", &err))?;
        let raw_status: String = device_row
            .try_get("status")
            .map_err(|err| map_sqlx_err("read device status", &err))?;
        if owner_user_id != user_id.as_str()
            || DeviceKeyStatus::from_db_str(&raw_status)? != DeviceKeyStatus::Active
        {
            return Err(ServerError::DpopDeviceRevoked);
        }

        let affected = sqlx::query(
            "UPDATE sessions \
             SET device_id = $2 \
             WHERE session_id = $1 \
               AND user_id = $3 \
               AND device_id IS NULL \
               AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(device_id.as_str())
        .bind(user_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("bind sessions.device_id", &err))?
        .rows_affected();

        if affected == 1 {
            tx.commit()
                .await
                .map_err(|err| map_sqlx_err("commit bind_session_device tx", &err))?;
            return Ok(());
        }

        let session_row = sqlx::query(
            "SELECT user_id, device_id, revoked_at FROM sessions WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("inspect session after bind_session_device", &err))?
        .ok_or(ServerError::SessionInvalid)?;

        let sess_user_id: String = session_row
            .try_get("user_id")
            .map_err(|err| map_sqlx_err("read session user_id", &err))?;
        if sess_user_id != user_id.as_str() {
            return Err(ServerError::SessionInvalid);
        }

        let revoked_at: Option<DateTime<Utc>> = session_row
            .try_get("revoked_at")
            .map_err(|err| map_sqlx_err("read session revoked_at", &err))?;
        if revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }

        let existing_device: Option<String> = session_row
            .try_get("device_id")
            .map_err(|err| map_sqlx_err("read session device_id", &err))?;
        match existing_device.as_deref() {
            Some(bound) if bound == device_id.as_str() => {
                tx.commit().await.map_err(|err| {
                    map_sqlx_err("commit idempotent bind_session_device tx", &err)
                })?;
                Ok(())
            }
            Some(_) => Err(ServerError::DpopSessionDeviceMismatch),
            None => Err(ServerError::SessionInvalid),
        }
    }

    async fn revoke_sessions_for_device(
        &self,
        device_id: &DeviceId,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        // ADR-005 §3.4.1 lock hierarchy: resolve owning `user_id` non-locking first, then
        // acquire Level 3b (`accounts FOR SHARE`) -> Level 4 (`device_public_keys FOR SHARE`)
        // -> Level 5 (`sessions` -> `step_up_assertions`) inside the transaction to guarantee
        // zero `40P01` AB-BA deadlocks against `rotate_password_hash` / `set_account_status`.
        let Some(owner_user_id) = sqlx::query_scalar::<_, String>(
            "SELECT user_id FROM device_public_keys WHERE device_id = $1",
        )
        .bind(device_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("lookup device owner for revoke_sessions_for_device", &err))?
        else {
            return Ok(0);
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin revoke_sessions_for_device tx", &err))?;

        // Level 3b: Lock owning account FOR SHARE.
        sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1 FOR SHARE")
            .bind(&owner_user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| {
                map_sqlx_err(
                    "lock account FOR SHARE for revoke_sessions_for_device",
                    &err,
                )
            })?;

        // Level 4: Lock device row FOR SHARE.
        let device_present = sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM device_public_keys WHERE device_id = $1 FOR SHARE",
        )
        .bind(device_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| {
            map_sqlx_err(
                "lock device_public_keys FOR SHARE for revoke_sessions_for_device",
                &err,
            )
        })?;
        if device_present.is_none() {
            tx.commit()
                .await
                .map_err(|err| map_sqlx_err("commit empty revoke_sessions_for_device tx", &err))?;
            return Ok(0);
        }

        // Level 5: Revoke bound sessions -> step_up_assertions (user_id-scoped to use index).
        let revoked_sessions = sqlx::query(
            "UPDATE sessions SET revoked_at = $2 \
             WHERE user_id = $3 AND device_id = $1 AND revoked_at IS NULL",
        )
        .bind(device_id.as_str())
        .bind(now)
        .bind(&owner_user_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke device-bound sessions", &err))?
        .rows_affected();

        sqlx::query(
            "UPDATE step_up_assertions SET revoked_at = $2 \
             WHERE session_id IN ( \
                 SELECT session_id FROM sessions WHERE user_id = $3 AND device_id = $1 \
             ) \
               AND revoked_at IS NULL",
        )
        .bind(device_id.as_str())
        .bind(now)
        .bind(&owner_user_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke device-bound step_up_assertions", &err))?;

        let dev_ids = [device_id.as_str().to_owned()];
        pg_delete_edit_leases_for_user_devices_tx(&mut tx, &owner_user_id, &dev_ids).await?;

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit revoke_sessions_for_device tx", &err))?;
        Ok(revoked_sessions)
    }

    #[allow(clippy::too_many_lines)]
    async fn upsert_totp_enrollment(
        &self,
        record: TotpEnrollmentRecord,
        expected_credentials_version: i64,
        now: DateTime<Utc>,
    ) -> Result<i64, ServerError> {
        if record.confirmed {
            return Err(ServerError::BadRequest {
                code: "INVALID_TOTP_ENROLLMENT_STATE",
                message: "upsert_totp_enrollment only accepts pending unconfirmed enrollments"
                    .to_owned(),
            });
        }
        let session_id = record
            .enrolled_by_session_id
            .ok_or(ServerError::SessionInvalid)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin upsert_totp_enrollment tx", &err))?;

        let account_row = sqlx::query(
            "SELECT status, credentials_version \
             FROM accounts WHERE user_id = $1 FOR SHARE",
        )
        .bind(record.user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock account for upsert_totp_enrollment", &err))?
        .ok_or(ServerError::SessionInvalid)?;

        let raw_status: String = account_row
            .try_get("status")
            .map_err(|err| map_sqlx_err("read account.status", &err))?;
        let status = AccountStatus::from_db_str(&raw_status)?;
        if status != AccountStatus::Active {
            return Err(ServerError::AccountInactive { status });
        }
        let current_version: i64 = account_row
            .try_get("credentials_version")
            .map_err(|err| map_sqlx_err("read account.credentials_version", &err))?;
        if current_version != expected_credentials_version {
            return Err(ServerError::Conflict {
                code: "CREDENTIALS_CONFLICT",
                message:
                    "account credentials were modified concurrently; retry with current credentials"
                        .to_owned(),
            });
        }

        let session_row = sqlx::query(
            "SELECT user_id, revoked_at, access_expires_at \
             FROM sessions WHERE session_id = $1 FOR SHARE",
        )
        .bind(session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock session for upsert_totp_enrollment", &err))?
        .ok_or(ServerError::SessionInvalid)?;

        let session_user_id: String = session_row
            .try_get("user_id")
            .map_err(|err| map_sqlx_err("read session.user_id", &err))?;
        if session_user_id != record.user_id.as_str() {
            return Err(ServerError::SessionInvalid);
        }
        let session_revoked_at: Option<DateTime<Utc>> = session_row
            .try_get("revoked_at")
            .map_err(|err| map_sqlx_err("read session.revoked_at", &err))?;
        if session_revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        let session_access_expires_at: DateTime<Utc> = session_row
            .try_get("access_expires_at")
            .map_err(|err| map_sqlx_err("read session.access_expires_at", &err))?;
        if now >= session_access_expires_at {
            return Err(ServerError::SessionExpired);
        }

        let maybe_row = sqlx::query(
            "INSERT INTO totp_enrollments \
             (user_id, encrypted_seed, seed_nonce, key_version, enrollment_generation, \
              confirmed, last_used_time_step, failed_attempts, window_started_at, \
              locked_until, created_at, updated_at, confirmed_at, \
              enrolled_by_session_id, pending_expires_at) \
             VALUES ($1, $2, $3, $4, 1, FALSE, NULL, 0, NULL, NULL, $5, $6, NULL, $7, $8) \
             ON CONFLICT (user_id) DO UPDATE SET \
               encrypted_seed = EXCLUDED.encrypted_seed, \
               seed_nonce = EXCLUDED.seed_nonce, \
               key_version = EXCLUDED.key_version, \
               enrollment_generation = totp_enrollments.enrollment_generation + 1, \
               confirmed = FALSE, \
               last_used_time_step = NULL, \
               failed_attempts = 0, \
               window_started_at = NULL, \
               locked_until = NULL, \
               created_at = EXCLUDED.created_at, \
               updated_at = EXCLUDED.updated_at, \
               confirmed_at = NULL, \
               enrolled_by_session_id = EXCLUDED.enrolled_by_session_id, \
               pending_expires_at = EXCLUDED.pending_expires_at \
             WHERE totp_enrollments.confirmed = FALSE \
             RETURNING enrollment_generation",
        )
        .bind(record.user_id.as_str())
        .bind(&record.encrypted_seed)
        .bind(record.seed_nonce.as_slice())
        .bind(record.key_version)
        .bind(record.created_at)
        .bind(record.updated_at)
        .bind(Some(session_id))
        .bind(record.pending_expires_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("upsert_totp_enrollment", &err))?;

        let row = maybe_row.ok_or_else(|| ServerError::Conflict {
            code: "TOTP_ALREADY_ENROLLED",
            message: "TOTP MFA is already enrolled and confirmed for this account".to_owned(),
        })?;

        let generation = row
            .try_get::<i64, _>("enrollment_generation")
            .map_err(|err| map_sqlx_err("read totp.enrollment_generation", &err))?;

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit upsert_totp_enrollment tx", &err))?;

        Ok(generation)
    }

    async fn find_totp_enrollment(
        &self,
        user_id: &UserId,
    ) -> Result<Option<TotpEnrollmentRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT user_id, encrypted_seed, seed_nonce, key_version, enrollment_generation, \
             confirmed, last_used_time_step, failed_attempts, window_started_at, locked_until, \
             created_at, updated_at, confirmed_at, enrolled_by_session_id, pending_expires_at \
             FROM totp_enrollments WHERE user_id = $1",
        )
        .bind(user_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("find_totp_enrollment", &err))?;

        row.as_ref().map(parse_totp_row).transpose()
    }

    #[allow(clippy::too_many_lines)]
    async fn record_totp_success(
        &self,
        user_id: &UserId,
        expected_enrollment_generation: i64,
        expected_confirm_session_id: Option<Uuid>,
        time_step: i64,
        confirm: bool,
        now: DateTime<Utc>,
    ) -> Result<TotpCommitOutcome, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin record_totp_success tx", &err))?;

        // Lock `accounts` FOR SHARE before `totp_enrollments` FOR UPDATE so TOTP
        // confirmation serializes cleanly against `rotate_password_hash` (`accounts FOR UPDATE`),
        // closing the READ COMMITTED phantom-row window with zero deadlock risk.
        let account_row = sqlx::query("SELECT status FROM accounts WHERE user_id = $1 FOR SHARE")
            .bind(user_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("lock account for record_totp_success", &err))?
            .ok_or(ServerError::SessionInvalid)?;
        let raw_status: String = account_row
            .try_get("status")
            .map_err(|err| map_sqlx_err("read account.status", &err))?;
        let status = AccountStatus::from_db_str(&raw_status)?;
        if status != AccountStatus::Active {
            return Err(ServerError::AccountInactive { status });
        }

        let row = sqlx::query(
            "SELECT enrollment_generation, confirmed, last_used_time_step, locked_until, \
                    enrolled_by_session_id, pending_expires_at \
             FROM totp_enrollments WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock totp enrollment for success", &err))?
        .ok_or(ServerError::TotpEnrollmentRequired)?;

        let current_generation: i64 = row
            .try_get("enrollment_generation")
            .map_err(|err| map_sqlx_err("read totp.enrollment_generation", &err))?;
        if current_generation != expected_enrollment_generation {
            return Ok(TotpCommitOutcome::EnrollmentChanged);
        }

        let current_confirmed: bool = row
            .try_get("confirmed")
            .map_err(|err| map_sqlx_err("read totp.confirmed", &err))?;
        if confirm {
            if current_confirmed {
                return Ok(TotpCommitOutcome::AlreadyConfirmed);
            }
            let enrolled_by_session_id: Option<Uuid> = row
                .try_get("enrolled_by_session_id")
                .map_err(|err| map_sqlx_err("read totp.enrolled_by_session_id", &err))?;
            if expected_confirm_session_id.is_none()
                || enrolled_by_session_id != expected_confirm_session_id
            {
                return Ok(TotpCommitOutcome::PendingSessionMismatch);
            }
            let pending_expires_at: Option<DateTime<Utc>> = row
                .try_get("pending_expires_at")
                .map_err(|err| map_sqlx_err("read totp.pending_expires_at", &err))?;
            if pending_expires_at.is_none_or(|exp| now >= exp) {
                return Ok(TotpCommitOutcome::PendingExpired);
            }
        } else if !current_confirmed {
            return Ok(TotpCommitOutcome::EnrollmentChanged);
        }

        let locked_until: Option<DateTime<Utc>> = row
            .try_get("locked_until")
            .map_err(|err| map_sqlx_err("read totp.locked_until", &err))?;
        if let Some(until) = locked_until
            && until > now
        {
            let remaining = (until - now).num_seconds().max(1);
            return Ok(TotpCommitOutcome::RateLimited {
                retry_after_secs: u64::try_from(remaining).unwrap_or(1),
            });
        }

        let last_used: Option<i64> = row
            .try_get("last_used_time_step")
            .map_err(|err| map_sqlx_err("read totp.last_used_time_step", &err))?;
        if let Some(last) = last_used
            && time_step <= last
        {
            return Ok(TotpCommitOutcome::ReplayDetected);
        }

        let affected = sqlx::query(
            "UPDATE totp_enrollments \
             SET last_used_time_step = $2, \
                 confirmed = CASE WHEN $3 THEN TRUE ELSE confirmed END, \
                 confirmed_at = CASE WHEN $3 AND confirmed_at IS NULL THEN $4 ELSE confirmed_at END, \
                 updated_at = $4, \
                 failed_attempts = 0, \
                 window_started_at = NULL, \
                 locked_until = NULL, \
                 enrolled_by_session_id = CASE WHEN $3 THEN NULL ELSE enrolled_by_session_id END, \
                 pending_expires_at = CASE WHEN $3 THEN NULL ELSE pending_expires_at END \
             WHERE user_id = $1 \
               AND enrollment_generation = $5 \
               AND confirmed = (NOT $3) \
               AND (NOT $3 OR (enrolled_by_session_id = $6 AND pending_expires_at IS NOT NULL AND pending_expires_at > $4)) \
               AND (locked_until IS NULL OR locked_until <= $4) \
               AND (last_used_time_step IS NULL OR last_used_time_step < $2)",
        )
        .bind(user_id.as_str())
        .bind(time_step)
        .bind(confirm)
        .bind(now)
        .bind(expected_enrollment_generation)
        .bind(expected_confirm_session_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("record_totp_success", &err))?
        .rows_affected();

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit record_totp_success tx", &err))?;

        if affected == 1 {
            Ok(TotpCommitOutcome::Accepted)
        } else {
            Ok(TotpCommitOutcome::EnrollmentChanged)
        }
    }

    async fn record_totp_failure(
        &self,
        user_id: &UserId,
        expected_enrollment_generation: i64,
        now: DateTime<Utc>,
        max_attempts: u32,
        window_secs: i64,
    ) -> Result<TotpRateLimitState, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin record_totp_failure tx", &err))?;

        let row = sqlx::query(
            "SELECT user_id, encrypted_seed, seed_nonce, key_version, enrollment_generation, \
             confirmed, last_used_time_step, failed_attempts, window_started_at, locked_until, \
             created_at, updated_at, confirmed_at, enrolled_by_session_id, pending_expires_at \
             FROM totp_enrollments WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock totp enrollment", &err))?
        .ok_or(ServerError::TotpEnrollmentRequired)?;

        let mut record = parse_totp_row(&row)?;
        if record.enrollment_generation != expected_enrollment_generation {
            return Ok(TotpRateLimitState::EnrollmentChanged);
        }

        let outcome = apply_rate_limit_failure(&mut record, now, max_attempts, window_secs);

        let affected = sqlx::query(
            "UPDATE totp_enrollments \
             SET failed_attempts = $2, window_started_at = $3, locked_until = $4, updated_at = $5 \
             WHERE user_id = $1 AND enrollment_generation = $6",
        )
        .bind(user_id.as_str())
        .bind(record.failed_attempts)
        .bind(record.window_started_at)
        .bind(record.locked_until)
        .bind(now)
        .bind(expected_enrollment_generation)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("update totp rate limit state", &err))?
        .rows_affected();

        if affected == 0 {
            return Ok(TotpRateLimitState::EnrollmentChanged);
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit record_totp_failure tx", &err))?;

        Ok(outcome)
    }

    async fn create_step_up_assertion(&self, record: StepUpRecord) -> Result<(), ServerError> {
        sqlx::query(
            "INSERT INTO step_up_assertions \
             (assertion_id, session_id, user_id, token_hash, verified_time_step, issued_at, expires_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(record.assertion_id)
        .bind(record.session_id)
        .bind(record.user_id.as_str())
        .bind(record.token_hash.as_slice())
        .bind(record.verified_time_step)
        .bind(record.issued_at)
        .bind(record.expires_at)
        .bind(record.revoked_at)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("create_step_up_assertion", &err))?;
        Ok(())
    }

    async fn find_step_up_by_token_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<StepUpRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT assertion_id, session_id, user_id, token_hash, verified_time_step, \
             issued_at, expires_at, revoked_at \
             FROM step_up_assertions WHERE token_hash = $1",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("find_step_up_by_token_hash", &err))?;

        row.as_ref().map(parse_step_up_row).transpose()
    }
}

// ---------------------------------------------------------------------------
// PolicyStore Trait (Story #18)
// ---------------------------------------------------------------------------

/// Persistence interface for workspace/resource RBAC role bindings and ABAC rules.
/// Request payload for an atomically authorized workspace/resource role assignment.
#[derive(Debug, Clone)]
pub struct AtomicRoleAssignmentRequest {
    /// Whether the authenticated caller holds global `AccountRole::Admin` privilege.
    pub actor_is_global_admin: bool,
    /// Role binding to persist (`assignment.granted_by` is the authenticated actor).
    pub assignment: WorkspaceRoleAssignment,
}

/// Request payload for an atomically authorized workspace/resource role revocation.
#[derive(Debug, Clone)]
pub struct AtomicRoleRevocationRequest {
    /// Authenticated actor requesting revocation.
    pub actor_user_id: UserId,
    /// Whether the authenticated caller holds global `AccountRole::Admin` privilege.
    pub actor_is_global_admin: bool,
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional target resource identifier (`None` for workspace-wide or `workspace_only`).
    pub resource_id: Option<ResourceId>,
    /// Target user whose role binding(s) are being revoked.
    pub target_user_id: UserId,
    /// When `true`, revokes ONLY the workspace-level (`resource_id = None`) binding.
    pub workspace_only: bool,
    /// Timestamp written to `revoked_at`.
    pub now: DateTime<Utc>,
}

/// Outcome of an atomic workspace/resource role revocation, including the count of
/// active workspace manifest envelopes atomically revoked inside the same transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicRoleRevocationOutcome {
    /// `true` iff at least one active role binding was mutated.
    pub revoked: bool,
    /// Number of active manifest envelopes atomically revoked under the workspace lock.
    pub revoked_manifest_envelopes: u64,
}

#[async_trait]
pub trait PolicyStore: Send + Sync + fmt::Debug {
    /// Assigns or updates an RBAC role binding (clearing any prior `revoked_at`).
    async fn upsert_role_assignment(
        &self,
        assignment: WorkspaceRoleAssignment,
    ) -> Result<WorkspaceRoleAssignment, ServerError>;

    /// Atomically verifies grantor authority, target-owner modification privilege,
    /// reserved manifest resource rejection, and the `>= 1` active workspace owner
    /// invariant inside a workspace-serialized transaction before persisting the role.
    async fn assign_role_assignment_atomic(
        &self,
        req: AtomicRoleAssignmentRequest,
    ) -> Result<WorkspaceRoleAssignment, ServerError>;

    /// Lists RBAC role assignments for a workspace (sorted deterministically).
    async fn list_role_assignments(
        &self,
        workspace_id: &WorkspaceId,
        include_revoked: bool,
    ) -> Result<Vec<WorkspaceRoleAssignment>, ServerError>;

    /// Lists active RBAC role assignments for a single user in a workspace.
    async fn list_user_role_assignments(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
    ) -> Result<Vec<WorkspaceRoleAssignment>, ServerError>;

    /// Revokes a specific workspace or resource role binding for `user_id`.
    /// When `resource_id` is `None`, cascade-revokes all workspace and resource-scoped
    /// bindings for `user_id` in `workspace_id`.
    /// Returns `true` if an active binding was revoked, `false` otherwise.
    async fn revoke_role_assignment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError>;

    /// Revokes ONLY the workspace-level (`resource_id = None`) role binding for `user_id`,
    /// preserving any independent resource-scoped role bindings (e.g., restricted-document guests).
    /// Returns `true` if an active workspace-level binding was revoked, `false` otherwise.
    async fn revoke_workspace_level_role_only(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError>;

    /// Atomically verifies grantor authority, target-owner revocation privilege,
    /// reserved manifest resource rejection, and the `>= 1` active workspace owner
    /// invariant inside a workspace-serialized transaction before revoking role(s).
    /// Returns `true` iff at least one active binding was mutated.
    async fn revoke_role_assignment_atomic(
        &self,
        req: AtomicRoleRevocationRequest,
    ) -> Result<bool, ServerError> {
        Ok(self
            .revoke_role_assignment_atomic_with_envelope_count(req)
            .await?
            .revoked)
    }

    /// Same atomic role revocation as [`Self::revoke_role_assignment_atomic`], additionally
    /// returning the count of active manifest envelopes atomically revoked inside the transaction.
    async fn revoke_role_assignment_atomic_with_envelope_count(
        &self,
        req: AtomicRoleRevocationRequest,
    ) -> Result<AtomicRoleRevocationOutcome, ServerError>;

    /// Creates a new validated ABAC rule. Fails with `RULE_ALREADY_EXISTS` on duplicate `rule_id`.
    async fn create_abac_rule(&self, rule: AbacRule) -> Result<AbacRule, ServerError>;

    /// Updates an existing ABAC rule in a workspace. Fails with `NotFound` if absent.
    async fn update_abac_rule(&self, rule: AbacRule) -> Result<AbacRule, ServerError>;

    /// Finds an ABAC rule by `(workspace_id, rule_id)`.
    async fn find_abac_rule(
        &self,
        workspace_id: &WorkspaceId,
        rule_id: Uuid,
    ) -> Result<Option<AbacRule>, ServerError>;

    /// Lists ABAC rules for a workspace ordered by `(priority DESC, rule_id ASC)`.
    async fn list_abac_rules(
        &self,
        workspace_id: &WorkspaceId,
        include_disabled: bool,
    ) -> Result<Vec<AbacRule>, ServerError>;

    /// Deletes an ABAC rule from a workspace. Returns `true` if deleted.
    async fn delete_abac_rule(
        &self,
        workspace_id: &WorkspaceId,
        rule_id: Uuid,
    ) -> Result<bool, ServerError>;

    /// Atomically replaces all ABAC rules in `workspace_id` with `rules`.
    async fn replace_workspace_abac_rules(
        &self,
        workspace_id: &WorkspaceId,
        rules: Vec<AbacRule>,
    ) -> Result<Vec<AbacRule>, ServerError>;

    /// Returns `true` iff at least one signed `WorkspaceAuthorityStatement` exists for `workspace_id`.
    async fn has_workspace_authority(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<bool, ServerError>;

    /// Lists signed `WorkspaceAuthorityStatement` records for `workspace_id` ordered by
    /// `authority_seq ASC`, optionally returning only statements with `authority_seq > since`.
    async fn list_workspace_authority_statements(
        &self,
        workspace_id: &WorkspaceId,
        since_authority_seq: Option<u64>,
    ) -> Result<Vec<WorkspaceAuthorityStatementRecord>, ServerError>;

    /// Atomically verifies and appends a signed `WorkspaceAuthorityStatement` under the
    /// workspace role lock (`L1`), synchronizes workspace-level `workspace_roles`, revokes
    /// active envelopes of removed members, and marks the workspace manifest `stale` if any
    /// member was removed.
    async fn append_workspace_authority_statement(
        &self,
        req: AppendWorkspaceAuthorityRequest,
    ) -> Result<AppendWorkspaceAuthorityResult, ServerError>;

    /// Returns `true` iff `user_id` appeared as a member in ANY signed
    /// `WorkspaceAuthorityStatement[1..N]` for `workspace_id` (ADR-005 §3.2.3).
    async fn user_appeared_in_workspace_authority_history(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
    ) -> Result<bool, ServerError>;

    /// Returns the underlying [`InMemoryPolicyStore`] when backed by the in-memory
    /// backend so [`crate::http::AppState`] can wire atomic Level 1 -> Level 2 store parity.
    #[doc(hidden)]
    fn as_in_memory_policy_store(&self) -> Option<&InMemoryPolicyStore> {
        None
    }
}

// ---------------------------------------------------------------------------
// KeyVaultStore Trait (Story #21)
// ---------------------------------------------------------------------------

/// Persistence interface for registered client X25519 public keys, opaque
/// resource indexes, and wrapped-only per-recipient key envelopes.
#[async_trait]
pub trait KeyVaultStore: Send + Sync + fmt::Debug {
    /// Registers a validated 32-byte X25519 public key for a client device.
    ///
    /// Rejects duplicate `device_id` belonging to another user (`DEVICE_ID_CONFLICT`)
    /// or already registered by the same user (`DEVICE_ALREADY_REGISTERED`).
    async fn register_device_key(
        &self,
        record: DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord, ServerError>;

    /// Looks up a registered device public key by opaque `DeviceId`.
    async fn find_device_key(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<DevicePublicKeyRecord>, ServerError>;

    /// Lists all registered device keys owned by `user_id`.
    async fn list_user_devices(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<DevicePublicKeyRecord>, ServerError>;

    /// Lists registered device keys owned by `user_id` with bounded SQL `LIMIT`/`OFFSET`
    /// pagination and optional active-only filtering.
    async fn list_user_devices_paginated(
        &self,
        user_id: &UserId,
        active_only: bool,
        limit: u32,
        offset: u64,
    ) -> Result<DeviceListPage, ServerError>;

    /// Returns the total active device count and active Ed25519 `DPoP`-enrolled device
    /// count for `user_id` (used by the ADR-005 §4.2 Phase 2 one-way ratchet).
    async fn summarize_user_active_dpop_devices(
        &self,
        user_id: &UserId,
    ) -> Result<AccountDpopDeviceSummary, ServerError>;

    /// Updates a registered device's server-controlled [`DeviceTrustPosture`]
    /// (admin-only / attested endpoint).
    async fn update_device_trust_posture(
        &self,
        device_id: &DeviceId,
        trust_posture: DeviceTrustPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError>;

    /// Updates a registered device's server-controlled [`HardwareIsolationPosture`]
    /// (admin-only / attested endpoint).
    async fn update_device_hardware_isolation_posture(
        &self,
        device_id: &DeviceId,
        hardware_isolation_posture: HardwareIsolationPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError>;

    /// Atomically revokes `device_id` AND cascade-revokes all active wrapped key
    /// envelopes targeting that `device_id`.
    async fn revoke_device_key(
        &self,
        device_id: &DeviceId,
        now: DateTime<Utc>,
    ) -> Result<DeviceRevocationResult, ServerError>;

    /// Creates a new opaque resource metadata index (zero plaintext filenames/content).
    async fn create_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError>;

    /// Looks up an opaque resource by `(workspace_id, resource_id)`.
    async fn find_opaque_resource(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<Option<OpaqueResourceRecord>, ServerError>;

    /// Updates an opaque resource while enforcing strict `current_key_version` monotonicity.
    async fn update_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError>;

    /// Persists a wrapped key envelope after verifying resource existence, active
    /// recipient device ownership, exact `key_version == current_key_version` match,
    /// and anti-substitution uniqueness.
    async fn store_wrapped_envelope(
        &self,
        envelope: WrappedKeyEnvelopeRecord,
    ) -> Result<WrappedKeyEnvelopeRecord, ServerError>;

    /// Atomically advances a resource to `new_key_version` (`> current_key_version`),
    /// optionally enforcing transactional optimistic CAS on `expected_current_key_version`,
    /// updates `current_blob_id`, revokes prior-version active envelopes, and inserts
    /// the replacement wrapped envelopes for active recipient devices.
    ///
    /// For workspace manifest resources (`res_workspace_manifest` / `__workspace_manifest__`),
    /// atomically validates active workspace membership (`409 RECIPIENT_NOT_IN_WORKSPACE`),
    /// strict Post-Quantum classical-device blockers when `strict_pq` is `true`
    /// (`409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`), 100% active member device coverage
    /// (`409 ROTATION_ROSTER_INCOMPLETE`), and resets `wkek_epoch_status` to `'active'` on commit.
    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError>;

    /// Lists wrapped key envelopes for `(workspace_id, resource_id)`.
    async fn list_wrapped_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        active_only: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError>;

    /// Lists active wrapped key envelopes scoped strictly to a single recipient
    /// `(workspace_id, resource_id, recipient_user_id, recipient_device_id, key_version)`.
    async fn list_active_envelopes_for_device_version(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: &UserId,
        recipient_device_id: &DeviceId,
        key_version: u32,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError>;

    /// Summarizes the PQ-hybrid vs classical wrap posture strictly for a single
    /// `(workspace_id, resource_id, key_version)` epoch without loading historical
    /// epochs, recipient identities, or key ciphertext.
    async fn summarize_envelope_epoch_posture(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<EpochWrapPosture, ServerError>;

    /// Lists distinct active recipient `UserId`s strictly for a single
    /// `(workspace_id, resource_id, key_version)` epoch without loading key ciphertext
    /// or historical epochs.
    async fn list_active_epoch_recipient_user_ids(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<Vec<UserId>, ServerError>;

    /// Lists distinct `ResourceId`s within `workspace_id` where `recipient_user_id`
    /// currently holds at least one active wrapped key envelope.
    async fn list_active_envelope_resources_for_user(
        &self,
        workspace_id: &WorkspaceId,
        recipient_user_id: &UserId,
    ) -> Result<Vec<ResourceId>, ServerError>;

    /// Atomically creates a new opaque resource and persists its initial batch
    /// of client-wrapped key envelopes for active recipient devices.
    async fn create_resource_with_envelopes(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<(OpaqueResourceRecord, Vec<WrappedKeyEnvelopeRecord>), ServerError>;

    /// Atomically persists a batch of client-wrapped key envelopes for an existing
    /// resource (e.g. sharing with additional authorized recipient devices).
    ///
    /// When `enforce_stale_wkek` is `true` and `resource_id` is a workspace manifest
    /// whose `wkek_epoch_status` is `'stale'`, fails closed with `409 WKEK_EPOCH_STALE`.
    async fn store_wrapped_envelopes_batch(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        enforce_stale_wkek: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError>;

    /// Revokes active wrapped key envelopes for a specific resource, optionally
    /// narrowed by recipient user, recipient device, and/or key version.
    async fn revoke_resource_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        recipient_device_id: Option<&DeviceId>,
        key_version: Option<u32>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError>;

    /// Cascade-revokes active wrapped key envelopes for `user_id` in `workspace_id`
    /// (scoped to `resource_id` if `Some`, or the whole workspace if `None`).
    async fn revoke_user_envelopes_in_scope(
        &self,
        user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError>;

    /// Atomically revokes all active device keys and active wrapped key envelopes
    /// for `user_id` (e.g. upon account revocation).
    async fn revoke_all_user_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<UserKeyRevocationResult, ServerError>;

    /// Atomically transitions `accounts.status = 'revoked'`, revokes all active sessions,
    /// step-up assertions, device keys, and wrapped key envelopes for `user_id`, and marks
    /// affected workspace manifests `stale` (`ACCOUNT_REVOKED`) in a single transaction (M-2).
    async fn revoke_account_and_all_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<AccountRevocationResult, ServerError>;

    /// Returns the workspace's active manifest `WKEK` version (`current_key_version` of
    /// `res_workspace_manifest` or `__workspace_manifest__`), or `None` if uninitialized.
    async fn find_workspace_current_wk_version(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<u32>, ServerError>;

    /// Returns the workspace manifest's current WKEK version and stale-epoch posture
    /// (`wk_version`, `status`, `stale_reason`, `stale_since`), or `None` if uninitialized.
    async fn find_workspace_wkek_epoch_state(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<WorkspaceWkekEpochState>, ServerError>;

    /// Atomically creates a new opaque resource and persists its single `O(1)`
    /// `WKEK -> DEK` wrapped key after verifying `wrapped_dek.wk_version` matches the
    /// workspace's active manifest `wk_version` fail-closed.
    ///
    /// When `require_pq_hybrid_wkek` is `true`, additionally verifies atomically that the
    /// workspace manifest at `wrapped_dek.wk_version` has zero active or revoked classical
    /// (`x25519-*`) WKEK envelopes, failing closed with `400 PQ_HYBRID_KEM_REQUIRED` otherwise.
    ///
    /// When `enforce_stale_wkek` is `true` and the workspace manifest's `wkek_epoch_status`
    /// is `'stale'`, fails closed with `409 WKEK_EPOCH_STALE`.
    async fn create_resource_with_workspace_wrapped_dek(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError>;

    /// Atomically rotates an existing resource to `new_key_version` with a fresh `O(1)`
    /// `WKEK -> DEK` wrapped key (optionally enforcing `require_existing_team_pool`,
    /// `require_pq_hybrid_wkek`, `enforce_stale_wkek`, and `expected_current_key_version`
    /// inside the locked transaction, verifying `new_wrapped_dek.wk_version == active_wk_version`,
    /// and revoking all prior active per-device envelopes AND prior `workspace_wrapped_deks`).
    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError>;

    /// Fetches the active `workspace_wrapped_dek` for `(workspace_id, resource_id)` at
    /// `key_version` (or highest active `key_version` if `None`).
    async fn find_active_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: Option<u32>,
    ) -> Result<Option<WorkspaceWrappedDekRecord>, ServerError>;

    /// Lists `workspace_wrapped_dek` records for `(workspace_id, resource_id)` ordered by
    /// `key_version DESC`.
    async fn list_workspace_wrapped_deks(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        active_only: bool,
    ) -> Result<Vec<WorkspaceWrappedDekRecord>, ServerError>;

    /// Looks up a user's `account_root_identities` record, if initialized.
    async fn find_account_root_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<AccountRootIdentityRecord>, ServerError>;

    /// Atomically registers a user's initial root signing identity (`root_generation = 1`)
    /// and genesis `DeviceRosterStatement[1, 1]`.
    async fn register_account_root_identity(
        &self,
        req: RegisterAccountRootRequest,
    ) -> Result<RegisterAccountRootResult, ServerError>;

    /// Atomically verifies and appends a `DeviceRosterStatement`, activates newly approved
    /// devices, revokes removed devices (with sessions/step-up/envelopes cascade + stale-WKEK
    /// transition and 16-attempt TOCTOU retry), and enforces ADR-005 §3.3.3 scoped
    /// `pending_approval` `DPoP` recovery-activation binding strictly on commit.
    async fn append_device_roster_statement(
        &self,
        req: AppendDeviceRosterRequest,
    ) -> Result<AppendDeviceRosterResult, ServerError>;

    /// Atomically performs admin break-glass root identity reset (`L2 -> L3b -> L4 -> L5`
    /// with 16-attempt TOCTOU retry): revokes all active & pending devices, sessions,
    /// step-up assertions, and wrapped envelopes, marks affected manifests `stale`,
    /// increments `root_generation`, resets `current_roster_seq = 0`, and preserves historical
    /// roster chains read-only.
    async fn reset_account_root_identity(
        &self,
        req: ResetAccountRootRequest,
    ) -> Result<ResetAccountRootResult, ServerError>;

    /// Lists persisted `DeviceRosterStatement` records for `user_id` ordered by
    /// `(root_generation ASC, roster_seq ASC)`, optionally filtered by `root_generation`
    /// and `roster_seq > since_roster_seq`.
    async fn list_device_roster_statements(
        &self,
        user_id: &UserId,
        root_generation: Option<u64>,
        since_roster_seq: Option<u64>,
    ) -> Result<Vec<DeviceRosterStatementRecord>, ServerError>;

    /// Looks up a `WkekEpochCommitment` for `workspace_id` at `wk_version` (or the workspace
    /// manifest's current `wk_version` when `wk_version` is `None`).
    async fn find_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        wk_version: Option<u32>,
    ) -> Result<Option<WkekEpochCommitmentRecord>, ServerError>;

    /// Atomically verifies and persists a standalone `WkekEpochCommitment` for the workspace
    /// manifest's current `wk_version`.
    async fn store_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        submission: WkekCommitmentSubmission,
    ) -> Result<WkekEpochCommitmentRecord, ServerError>;

    /// Atomically creates a new opaque resource, persists its initial wrapped envelopes, and
    /// optionally verifies and persists an inline `WkekEpochCommitment` (enforcing
    /// `409 WKEK_COMMITMENT_REQUIRED` when `require_signed_rosters == true` on manifests).
    async fn create_resource_with_envelopes_and_commitment(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<WkekEpochCommitmentRecord>,
        ),
        ServerError,
    >;

    /// Atomically rotates a resource's key version and wrapped envelopes, optionally verifying
    /// and persisting an inline `WkekEpochCommitment` in the same transaction (enforcing
    /// `409 WKEK_COMMITMENT_REQUIRED` when `require_signed_rosters == true` on manifests).
    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys_with_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        now: DateTime<Utc>,
    ) -> Result<(KeyRotationResult, Option<WkekEpochCommitmentRecord>), ServerError>;

    /// Atomically creates a new opaque resource with a team-pool `workspace_wrapped_dek` and
    /// optionally verifies and persists an inline `BlobFreshnessCommitment` (enforcing
    /// `409 BLOB_COMMITMENT_REQUIRED` when `require_blob_commitments == true`).
    #[allow(clippy::too_many_arguments)]
    async fn create_resource_with_workspace_wrapped_dek_and_commitment(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError>;

    /// Atomically rotates an existing resource with a fresh team-pool `workspace_wrapped_dek` and
    /// optionally verifies and persists an inline `BlobFreshnessCommitment` (enforcing
    /// `409 BLOB_COMMITMENT_REQUIRED` when `require_blob_commitments == true` or the resource is
    /// already committed).
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    async fn rotate_resource_workspace_wrapped_dek_and_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError>;

    /// Atomically creates a new opaque resource, persists its initial wrapped envelopes, and
    /// optionally verifies and persists inline `WkekEpochCommitment` and `BlobFreshnessCommitment`.
    #[allow(clippy::too_many_arguments)]
    async fn create_resource_with_envelopes_and_blob_commitment(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        wkek_commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<WkekEpochCommitmentRecord>,
        ),
        ServerError,
    >;

    /// Atomically rotates a resource's key version and wrapped envelopes, optionally verifying
    /// and persisting inline `WkekEpochCommitment` and `BlobFreshnessCommitment` in the same
    /// transaction.
    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys_with_blob_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        wkek_commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<(KeyRotationResult, Option<WkekEpochCommitmentRecord>), ServerError>;

    /// Atomically executes same-key CAS (`POST /v1/workspaces/{ws}/resources/{res}/commitment`)
    /// under `FOR UPDATE` (strict PG L1..L5 / `InMemory` `Policy -> KeyVault -> Identity`),
    /// verifying expected CAS fields, active signer account & device, write-capable role
    /// (`Editor`/`Admin`/`Owner`, strictly rejecting `Viewer`), active roster binding, normal vs
    /// one-time legacy backfill revision/`prev_blob_sha256` rules, and `verify_strict` before
    /// swinging `(current_blob_id, current_blob_sha256, prev_blob_sha256, current_revision, commitment_*)`.
    async fn commit_resource_blob(
        &self,
        input: CommitResourceBlobInput,
    ) -> Result<OpaqueResourceRecord, ServerError>;

    /// Atomically executes rolling-compatibility unsigned legacy CAS
    /// (`POST /v1/workspaces/{ws}/resources/{res}/commitment` with all commitment fields omitted)
    /// strictly when the workspace has ZERO `WorkspaceAuthorityStatement` rows and
    /// `opaque_resources.current_blob_sha256 IS NULL` (one-way ratchet preserved).
    async fn commit_resource_blob_legacy_unsigned(
        &self,
        _input: CommitResourceBlobLegacyCasInput,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        Err(ServerError::Conflict {
            code: "BLOB_COMMITMENT_REQUIRED",
            message: "legacy unsigned CAS is not supported by this KeyVaultStore implementation"
                .to_owned(),
        })
    }

    /// Atomically acquires a new advisory edit lease (if absent or expired), renews an active
    /// lease already held by `(holder_user_id, holder_device_id)`, or reports the current active
    /// holder (`acquired = false`, `lease_token = None`) without modifying the lease.
    ///
    /// Enforces ADR-005 `L1 -> L3 -> L3b -> L4 -> L5a -> L5b` in PostgreSQL and
    /// `Policy -> KeyVault -> Identity` in memory, atomically verifying active edit-capable role,
    /// resource existence, active account, active owned device, and active device-bound session
    /// inside the write lock/transaction to eliminate concurrent revocation/logout TOCTOU races.
    #[allow(clippy::too_many_arguments)]
    async fn acquire_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        holder_user_id: &UserId,
        holder_device_id: &DeviceId,
        holder_session_id: Uuid,
        ttl_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AcquireEditLeaseResult, ServerError>;

    /// Atomically releases an active edit lease on `(workspace_id, resource_id)`.
    ///
    /// When `force == false`, requires an active edit-capable role (`KeyUnwrapEdit`) and releases
    /// ONLY if the active lease is held by `(caller_user_id, caller_device_id)`. When
    /// `force == true`, requires an active workspace-level `Owner|Admin` role (`WorkspaceManage`)
    /// and a valid active `step_up_assertion_id` bound to `(caller_user_id, caller_session_id)`,
    /// releasing any active lease regardless of holder and returning `previous_holder_user_id` for
    /// audit logging.
    ///
    /// Enforces ADR-005 `L1 -> L3 -> L3b -> L4 -> L5a -> [L5a'] -> L5b` in PostgreSQL and
    /// `Policy -> KeyVault -> Identity` in memory.
    #[allow(clippy::too_many_arguments)]
    async fn release_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        caller_user_id: &UserId,
        caller_device_id: &DeviceId,
        caller_session_id: Uuid,
        force: bool,
        step_up_assertion_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<ReleaseEditLeaseResult, ServerError>;

    /// Fetches the active non-expired (`expires_at > now`) edit lease for
    /// `(workspace_id, resource_id)` without ever loading or returning `lease_token`.
    /// Enforces `L3 -> L5` (`400` on manifest, `404` on missing resource).
    async fn get_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        now: DateTime<Utc>,
    ) -> Result<Option<EditLeaseView>, ServerError>;

    /// Lists up to `limit` (`1..=500`) active non-expired (`expires_at > now`) edit leases in
    /// `workspace_id`, ordered deterministically by `resource_id ASC`, with `truncated = true`
    /// iff more than `limit` active leases exist. Never selects or returns `lease_token`.
    async fn list_workspace_edit_leases(
        &self,
        workspace_id: &WorkspaceId,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<WorkspaceEditLeaseList, ServerError>;

    /// Returns the underlying [`InMemoryKeyVaultStore`] when backed by the in-memory
    /// backend so [`crate::http::AppState`] can wire atomic Level 4 -> Level 5 store parity.
    #[doc(hidden)]
    fn as_in_memory_key_vault_store(&self) -> Option<&InMemoryKeyVaultStore> {
        None
    }
}

// ---------------------------------------------------------------------------
// AuditStore Trait (Stories #18 & #21)
// ---------------------------------------------------------------------------

/// Persistence interface for the tamper-evident SHA-256 hash-chained audit log.
#[async_trait]
pub trait AuditStore: Send + Sync + fmt::Debug {
    /// Atomically appends an audit event to the SHA-256 hash chain.
    async fn append_audit_event(&self, event: NewAuditEvent) -> Result<AuditLogEntry, ServerError>;

    /// Lists audit log entries in ascending `seq` order (optionally filtered by workspace).
    async fn list_audit_entries(
        &self,
        workspace_id: Option<&WorkspaceId>,
    ) -> Result<Vec<AuditLogEntry>, ServerError>;

    /// Loads the complete audit chain and verifies every SHA-256 link and sequence number.
    /// Returns the total verified entry count.
    async fn verify_chain(&self) -> Result<u64, ServerError>;

    /// Phase A (locked, zero external I/O): captures and persists a signed audit checkpoint
    /// with `external_anchor_uri = NULL` when `force` is `true` or when `interval_events` /
    /// `interval_secs` thresholds are reached. Cleanly returns `Ok(None)` when `audit_log` is
    /// empty or unchanged since the last checkpoint.
    async fn persist_audit_checkpoint_if_needed(
        &self,
        signer: &AuditCheckpointSigner,
        captured_at: DateTime<Utc>,
        interval_events: u64,
        interval_secs: u64,
        force: bool,
    ) -> Result<Option<AuditCheckpointRecord>, ServerError>;

    /// Phase B query (unlocked): returns unanchored checkpoints (`external_anchor_uri IS NULL`)
    /// ordered by `checkpoint_id ASC`, capped to `limit`.
    async fn list_unanchored_checkpoints(
        &self,
        limit: usize,
    ) -> Result<Vec<AuditCheckpointRecord>, ServerError>;

    /// Returns the `captured_at` timestamp of the oldest unanchored checkpoint (for grace-window
    /// fail-closed gating), or `None` when all checkpoints are externally anchored.
    async fn oldest_unanchored_checkpoint_captured_at(
        &self,
    ) -> Result<Option<DateTime<Utc>>, ServerError>;

    /// Phase B update (unlocked): idempotently marks `checkpoint_id` anchored ONLY when
    /// `external_anchor_uri IS NULL`. Returns `true` if the row transitioned to anchored.
    async fn mark_checkpoint_anchored(
        &self,
        checkpoint_id: u64,
        external_anchor_uri: &str,
        external_anchor_receipt: &str,
    ) -> Result<bool, ServerError>;

    /// Reads an atomic snapshot of `audit_log` head, signed checkpoints, optional anchor
    /// checkpoint, and tail entries strictly after `since_seq` inside a single PostgreSQL
    /// `REPEATABLE READ READ ONLY` transaction (or single `InMemoryAuditStore` read lock).
    async fn read_audit_checkpoint_snapshot(
        &self,
        since_seq: Option<i64>,
        anchor_checkpoint_id: Option<u64>,
        since_checkpoint_id: Option<u64>,
        entries_limit: u32,
        checkpoints_limit: u32,
    ) -> Result<AuditCheckpointSnapshot, ServerError>;
}

// ---------------------------------------------------------------------------
// In-Memory PolicyStore, KeyVaultStore & AuditStore
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MemoryPolicyState {
    /// Key: `(workspace_id, resource_id_or_empty, user_id)`
    roles: HashMap<(String, String, String), WorkspaceRoleAssignment>,
    /// Key: `(workspace_id, rule_id)`
    rules: HashMap<(String, Uuid), AbacRule>,
    /// Key: `workspace_id`, ordered by `authority_seq ASC` (1, 2, ...).
    authority_statements: HashMap<String, Vec<WorkspaceAuthorityStatementRecord>>,
}

/// Thread-safe in-memory [`PolicyStore`] for deterministic unit & integration tests.
#[derive(Debug, Default)]
pub struct InMemoryPolicyStore {
    state: Arc<RwLock<MemoryPolicyState>>,
    linked_key_vault: std::sync::RwLock<Option<Weak<RwLock<MemoryKeyVaultState>>>>,
    linked_identity: std::sync::RwLock<Option<Weak<RwLock<MemoryState>>>>,
}

impl InMemoryPolicyStore {
    /// Creates an empty in-memory policy store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bidirectionally links this policy store with `key_vault` using `Weak` handles so
    /// workspace-level role revocations (`Policy -> KeyVault`) and atomic manifest key
    /// rotations (`Policy -> KeyVault -> Identity`) execute in strict deadlock-free lock order.
    pub fn link_key_vault(&self, key_vault: &InMemoryKeyVaultStore) {
        *self
            .linked_key_vault
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&key_vault.state));
        *key_vault
            .linked_policy
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&self.state));
    }

    /// Links this policy store with `identity` using a `Weak` handle so signed workspace
    /// authority transitions can verify member account existence strictly in
    /// `Policy -> KeyVault -> Identity` Lock DAG order.
    pub fn link_identity(&self, identity: &InMemoryIdentityStore) {
        *self
            .linked_identity
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&identity.state));
    }

    fn linked_key_vault_state(&self) -> Option<Arc<RwLock<MemoryKeyVaultState>>> {
        self.linked_key_vault
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
    }

    fn linked_identity_state(&self) -> Option<Arc<RwLock<MemoryState>>> {
        self.linked_identity
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
    }
}

fn role_scope_sentinel(resource_id: Option<&ResourceId>) -> String {
    resource_id.map_or_else(String::new, |id| id.as_str().to_owned())
}

fn sort_rules_deterministically(rules: &mut [AbacRule]) {
    rules.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

fn sort_roles_deterministically(roles: &mut [WorkspaceRoleAssignment]) {
    roles.sort_by(|a, b| {
        a.workspace_id
            .as_str()
            .cmp(b.workspace_id.as_str())
            .then_with(|| {
                let ra = a.resource_id.as_ref().map_or("", ResourceId::as_str);
                let rb = b.resource_id.as_ref().map_or("", ResourceId::as_str);
                ra.cmp(rb)
            })
            .then_with(|| a.user_id.as_str().cmp(b.user_id.as_str()))
    });
}

#[allow(clippy::too_many_lines)]
#[async_trait]
impl PolicyStore for InMemoryPolicyStore {
    fn as_in_memory_policy_store(&self) -> Option<&InMemoryPolicyStore> {
        Some(self)
    }

    async fn upsert_role_assignment(
        &self,
        assignment: WorkspaceRoleAssignment,
    ) -> Result<WorkspaceRoleAssignment, ServerError> {
        let mut guard = self.state.write().await;
        let key = (
            assignment.workspace_id.as_str().to_owned(),
            role_scope_sentinel(assignment.resource_id.as_ref()),
            assignment.user_id.as_str().to_owned(),
        );
        guard.roles.insert(key, assignment.clone());
        if (!assignment.role.allows_action(PolicyAction::KeyUnwrapEdit)
            || assignment.revoked_at.is_some())
            && let Some(kv_state) = self.linked_key_vault_state()
        {
            let mut kv_guard = kv_state.write().await;
            if let Some(ref res_id) = assignment.resource_id {
                delete_edit_lease_for_resource_if_no_workspace_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    &assignment.workspace_id,
                    res_id,
                    &assignment.user_id,
                );
            } else {
                let target_users = HashSet::from([assignment.user_id.as_str()]);
                delete_edit_leases_without_resource_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    &assignment.workspace_id,
                    &target_users,
                );
            }
        }
        Ok(assignment)
    }

    async fn assign_role_assignment_atomic(
        &self,
        req: AtomicRoleAssignmentRequest,
    ) -> Result<WorkspaceRoleAssignment, ServerError> {
        if req
            .assignment
            .resource_id
            .as_ref()
            .is_some_and(|res_id| is_workspace_manifest_resource_id(res_id.as_str()))
        {
            return Err(ServerError::BadRequest {
                code: "RESERVED_MANIFEST_RESOURCE_ID",
                message: "resource-scoped roles cannot be assigned to the workspace manifest; assign a workspace-level role instead".to_owned(),
            });
        }

        let mut guard = self.state.write().await;
        if req.assignment.resource_id.is_none()
            && guard
                .authority_statements
                .get(req.assignment.workspace_id.as_str())
                .is_some_and(|stmts| !stmts.is_empty())
        {
            return Err(ServerError::Conflict {
                code: "SIGNED_AUTHORITY_REQUIRED",
                message: "workspace has a signed authority chain; mutate workspace-level membership via POST /v1/workspaces/{workspace_id}/authority".to_owned(),
            });
        }
        if !req.actor_is_global_admin {
            let grantor_key = (
                req.assignment.workspace_id.as_str().to_owned(),
                role_scope_sentinel(None),
                req.assignment.granted_by.as_str().to_owned(),
            );
            let grantor_is_owner = match guard
                .roles
                .get(&grantor_key)
                .filter(|r| r.revoked_at.is_none())
                .map(|r| r.role)
            {
                Some(WorkspaceRole::Owner) => true,
                Some(WorkspaceRole::Admin) => false,
                _ => return Err(ServerError::AdminRequired),
            };

            if !grantor_is_owner && req.assignment.role == WorkspaceRole::Owner {
                return Err(ServerError::PolicyDenied {
                    code: "INSUFFICIENT_ROLE_PRIVILEGE",
                    message:
                        "only workspace owners or global administrators may grant the owner role"
                            .to_owned(),
                });
            }

            let target_ws_key = (
                req.assignment.workspace_id.as_str().to_owned(),
                role_scope_sentinel(None),
                req.assignment.user_id.as_str().to_owned(),
            );
            let target_is_ws_owner = guard
                .roles
                .get(&target_ws_key)
                .is_some_and(|r| r.revoked_at.is_none() && r.role == WorkspaceRole::Owner);
            let target_is_scope_owner = if req.assignment.resource_id.is_some() {
                let target_key = (
                    req.assignment.workspace_id.as_str().to_owned(),
                    role_scope_sentinel(req.assignment.resource_id.as_ref()),
                    req.assignment.user_id.as_str().to_owned(),
                );
                guard
                    .roles
                    .get(&target_key)
                    .is_some_and(|r| r.revoked_at.is_none() && r.role == WorkspaceRole::Owner)
            } else {
                target_is_ws_owner
            };

            if !grantor_is_owner && (target_is_ws_owner || target_is_scope_owner) {
                return Err(ServerError::PolicyDenied {
                    code: "INSUFFICIENT_ROLE_PRIVILEGE",
                    message: "only workspace owners or global administrators may modify a workspace owner's role".to_owned(),
                });
            }

            if target_is_ws_owner
                && req.assignment.resource_id.is_none()
                && req.assignment.role != WorkspaceRole::Owner
            {
                let active_owner_count = guard
                    .roles
                    .values()
                    .filter(|r| {
                        r.workspace_id == req.assignment.workspace_id
                            && r.resource_id.is_none()
                            && r.role == WorkspaceRole::Owner
                            && r.revoked_at.is_none()
                    })
                    .count();
                if active_owner_count <= 1 {
                    return Err(ServerError::Conflict {
                        code: "LAST_WORKSPACE_OWNER",
                        message: "cannot demote the last active owner of a workspace".to_owned(),
                    });
                }
            }
        }

        let key = (
            req.assignment.workspace_id.as_str().to_owned(),
            role_scope_sentinel(req.assignment.resource_id.as_ref()),
            req.assignment.user_id.as_str().to_owned(),
        );
        guard.roles.insert(key, req.assignment.clone());
        if (!req
            .assignment
            .role
            .allows_action(PolicyAction::KeyUnwrapEdit)
            || req.assignment.revoked_at.is_some())
            && let Some(kv_state) = self.linked_key_vault_state()
        {
            let mut kv_guard = kv_state.write().await;
            if let Some(ref res_id) = req.assignment.resource_id {
                delete_edit_lease_for_resource_if_no_workspace_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    &req.assignment.workspace_id,
                    res_id,
                    &req.assignment.user_id,
                );
            } else {
                let target_users = HashSet::from([req.assignment.user_id.as_str()]);
                delete_edit_leases_without_resource_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    &req.assignment.workspace_id,
                    &target_users,
                );
            }
        }
        Ok(req.assignment)
    }

    async fn list_role_assignments(
        &self,
        workspace_id: &WorkspaceId,
        include_revoked: bool,
    ) -> Result<Vec<WorkspaceRoleAssignment>, ServerError> {
        let guard = self.state.read().await;
        let mut out: Vec<WorkspaceRoleAssignment> = guard
            .roles
            .values()
            .filter(|r| {
                r.workspace_id == *workspace_id && (include_revoked || r.revoked_at.is_none())
            })
            .cloned()
            .collect();
        sort_roles_deterministically(&mut out);
        Ok(out)
    }

    async fn list_user_role_assignments(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
    ) -> Result<Vec<WorkspaceRoleAssignment>, ServerError> {
        let guard = self.state.read().await;
        let mut out: Vec<WorkspaceRoleAssignment> = guard
            .roles
            .values()
            .filter(|r| {
                r.workspace_id == *workspace_id && r.user_id == *user_id && r.revoked_at.is_none()
            })
            .cloned()
            .collect();
        sort_roles_deterministically(&mut out);
        Ok(out)
    }

    async fn revoke_role_assignment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError> {
        let mut guard = self.state.write().await;
        if resource_id.is_none() {
            let mut revoked_any = false;
            let mut revoked_workspace_level = false;
            for binding in guard.roles.values_mut() {
                if binding.workspace_id == *workspace_id
                    && binding.user_id == *user_id
                    && binding.revoked_at.is_none()
                {
                    binding.revoked_at = Some(now);
                    revoked_any = true;
                    if binding.resource_id.is_none() {
                        revoked_workspace_level = true;
                    }
                }
            }
            if revoked_any && let Some(kv_state) = self.linked_key_vault_state() {
                let mut kv_guard = kv_state.write().await;
                if revoked_workspace_level {
                    let _ = mark_workspace_manifest_stale_mem(
                        &mut kv_guard,
                        workspace_id,
                        WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                        now,
                    );
                }
                delete_edit_leases_for_user_in_workspace_mem(&mut kv_guard, workspace_id, user_id);
            }
            return Ok(revoked_any);
        }
        let key = (
            workspace_id.as_str().to_owned(),
            role_scope_sentinel(resource_id),
            user_id.as_str().to_owned(),
        );
        if let Some(binding) = guard.roles.get_mut(&key)
            && binding.revoked_at.is_none()
        {
            binding.revoked_at = Some(now);
            if let (Some(res_id), Some(kv_state)) = (resource_id, self.linked_key_vault_state()) {
                let mut kv_guard = kv_state.write().await;
                delete_edit_lease_for_resource_if_no_workspace_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    workspace_id,
                    res_id,
                    user_id,
                );
            }
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_workspace_level_role_only(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError> {
        let mut guard = self.state.write().await;
        let key = (
            workspace_id.as_str().to_owned(),
            role_scope_sentinel(None),
            user_id.as_str().to_owned(),
        );
        if let Some(binding) = guard.roles.get_mut(&key)
            && binding.revoked_at.is_none()
        {
            binding.revoked_at = Some(now);
            if let Some(kv_state) = self.linked_key_vault_state() {
                let mut kv_guard = kv_state.write().await;
                let _ = mark_workspace_manifest_stale_mem(
                    &mut kv_guard,
                    workspace_id,
                    WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                    now,
                );
                let target_users = HashSet::from([user_id.as_str()]);
                delete_edit_leases_without_resource_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    workspace_id,
                    &target_users,
                );
            }
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_role_assignment_atomic_with_envelope_count(
        &self,
        req: AtomicRoleRevocationRequest,
    ) -> Result<AtomicRoleRevocationOutcome, ServerError> {
        if req.workspace_only && req.resource_id.is_some() {
            return Err(ServerError::BadRequest {
                code: "INVALID_REVOKE_SCOPE",
                message: "workspace_only revocation cannot be combined with resource_id".to_owned(),
            });
        }
        if req
            .resource_id
            .as_ref()
            .is_some_and(|res_id| is_workspace_manifest_resource_id(res_id.as_str()))
        {
            return Err(ServerError::BadRequest {
                code: "RESERVED_MANIFEST_RESOURCE_ID",
                message: "resource-scoped roles cannot target the workspace manifest; revoke the workspace-level role instead".to_owned(),
            });
        }

        let mut guard = self.state.write().await;
        if req.resource_id.is_none()
            && guard
                .authority_statements
                .get(req.workspace_id.as_str())
                .is_some_and(|stmts| !stmts.is_empty())
        {
            return Err(ServerError::Conflict {
                code: "SIGNED_AUTHORITY_REQUIRED",
                message: "workspace has a signed authority chain; mutate workspace-level membership via POST /v1/workspaces/{workspace_id}/authority".to_owned(),
            });
        }
        if !req.actor_is_global_admin {
            let grantor_key = (
                req.workspace_id.as_str().to_owned(),
                role_scope_sentinel(None),
                req.actor_user_id.as_str().to_owned(),
            );
            let grantor_is_owner = match guard
                .roles
                .get(&grantor_key)
                .filter(|r| r.revoked_at.is_none())
                .map(|r| r.role)
            {
                Some(WorkspaceRole::Owner) => true,
                Some(WorkspaceRole::Admin) => false,
                _ => return Err(ServerError::AdminRequired),
            };

            if req.resource_id.is_none() {
                let target_ws_key = (
                    req.workspace_id.as_str().to_owned(),
                    role_scope_sentinel(None),
                    req.target_user_id.as_str().to_owned(),
                );
                let target_is_ws_owner = guard
                    .roles
                    .get(&target_ws_key)
                    .is_some_and(|r| r.revoked_at.is_none() && r.role == WorkspaceRole::Owner);
                if target_is_ws_owner {
                    if !grantor_is_owner {
                        return Err(ServerError::PolicyDenied {
                            code: "INSUFFICIENT_ROLE_PRIVILEGE",
                            message: "only workspace owners or global administrators may revoke a workspace owner".to_owned(),
                        });
                    }
                    let active_owner_count = guard
                        .roles
                        .values()
                        .filter(|r| {
                            r.workspace_id == req.workspace_id
                                && r.resource_id.is_none()
                                && r.role == WorkspaceRole::Owner
                                && r.revoked_at.is_none()
                        })
                        .count();
                    if active_owner_count <= 1 {
                        return Err(ServerError::Conflict {
                            code: "LAST_WORKSPACE_OWNER",
                            message: "cannot revoke the last active owner of a workspace"
                                .to_owned(),
                        });
                    }
                }
                if !grantor_is_owner && !req.workspace_only {
                    let target_has_any_owner_binding = guard.roles.values().any(|r| {
                        r.workspace_id == req.workspace_id
                            && r.user_id == req.target_user_id
                            && r.role == WorkspaceRole::Owner
                            && r.revoked_at.is_none()
                    });
                    if target_has_any_owner_binding {
                        return Err(ServerError::PolicyDenied {
                            code: "INSUFFICIENT_ROLE_PRIVILEGE",
                            message: "only workspace owners or global administrators may revoke a workspace owner".to_owned(),
                        });
                    }
                }
            } else if !grantor_is_owner {
                let target_ws_key = (
                    req.workspace_id.as_str().to_owned(),
                    role_scope_sentinel(None),
                    req.target_user_id.as_str().to_owned(),
                );
                let target_res_key = (
                    req.workspace_id.as_str().to_owned(),
                    role_scope_sentinel(req.resource_id.as_ref()),
                    req.target_user_id.as_str().to_owned(),
                );
                let target_is_owner_in_ws_or_scope = guard
                    .roles
                    .get(&target_ws_key)
                    .is_some_and(|r| r.revoked_at.is_none() && r.role == WorkspaceRole::Owner)
                    || guard
                        .roles
                        .get(&target_res_key)
                        .is_some_and(|r| r.revoked_at.is_none() && r.role == WorkspaceRole::Owner);
                if target_is_owner_in_ws_or_scope {
                    return Err(ServerError::PolicyDenied {
                        code: "INSUFFICIENT_ROLE_PRIVILEGE",
                        message: "only workspace owners or global administrators may revoke a workspace owner".to_owned(),
                    });
                }
            }
        }

        let (revoked_any, revoked_workspace_level) = if req.workspace_only {
            let key = (
                req.workspace_id.as_str().to_owned(),
                role_scope_sentinel(None),
                req.target_user_id.as_str().to_owned(),
            );
            if let Some(binding) = guard.roles.get_mut(&key)
                && binding.revoked_at.is_none()
            {
                binding.revoked_at = Some(req.now);
                (true, true)
            } else {
                (false, false)
            }
        } else if req.resource_id.is_none() {
            let mut revoked_any = false;
            let mut revoked_ws_level = false;
            for binding in guard.roles.values_mut() {
                if binding.workspace_id == req.workspace_id
                    && binding.user_id == req.target_user_id
                    && binding.revoked_at.is_none()
                {
                    binding.revoked_at = Some(req.now);
                    revoked_any = true;
                    if binding.resource_id.is_none() {
                        revoked_ws_level = true;
                    }
                }
            }
            (revoked_any, revoked_ws_level)
        } else {
            let key = (
                req.workspace_id.as_str().to_owned(),
                role_scope_sentinel(req.resource_id.as_ref()),
                req.target_user_id.as_str().to_owned(),
            );
            if let Some(binding) = guard.roles.get_mut(&key)
                && binding.revoked_at.is_none()
            {
                binding.revoked_at = Some(req.now);
                (true, false)
            } else {
                (false, false)
            }
        };

        // Level 1 (Policy.write) -> Level 2 (KeyVault.write): atomically revoke active manifest
        // envelopes for the removed member and mark workspace WKEK stale iff a workspace-level
        // (`resource_id = None`) role binding was actually revoked.
        let mut revoked_manifest_envelopes = 0u64;
        if revoked_any && let Some(kv_state) = self.linked_key_vault_state() {
            let mut kv_guard = kv_state.write().await;
            if revoked_workspace_level {
                for env in kv_guard.envelopes.values_mut() {
                    if env.workspace_id == req.workspace_id
                        && is_workspace_manifest_resource_id(env.resource_id.as_str())
                        && env.recipient_user_id == req.target_user_id
                        && env.status == WrappedEnvelopeStatus::Active
                    {
                        env.status = WrappedEnvelopeStatus::Revoked;
                        env.revoked_at = Some(req.now);
                        revoked_manifest_envelopes += 1;
                    }
                }
                let _ = mark_workspace_manifest_stale_mem(
                    &mut kv_guard,
                    &req.workspace_id,
                    WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                    req.now,
                );
            }
            if req.workspace_only {
                let target_users = HashSet::from([req.target_user_id.as_str()]);
                delete_edit_leases_without_resource_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    &req.workspace_id,
                    &target_users,
                );
            } else if let Some(ref res_id) = req.resource_id {
                delete_edit_lease_for_resource_if_no_workspace_edit_role_mem(
                    &guard,
                    &mut kv_guard,
                    &req.workspace_id,
                    res_id,
                    &req.target_user_id,
                );
            } else {
                delete_edit_leases_for_user_in_workspace_mem(
                    &mut kv_guard,
                    &req.workspace_id,
                    &req.target_user_id,
                );
            }
        }

        Ok(AtomicRoleRevocationOutcome {
            revoked: revoked_any,
            revoked_manifest_envelopes,
        })
    }

    async fn create_abac_rule(&self, rule: AbacRule) -> Result<AbacRule, ServerError> {
        rule.validate()?;
        let mut guard = self.state.write().await;
        if guard.rules.keys().any(|(_, id)| *id == rule.rule_id) {
            return Err(ServerError::Conflict {
                code: "RULE_ALREADY_EXISTS",
                message: "an ABAC policy rule with this rule_id already exists".to_owned(),
            });
        }
        let key = (rule.workspace_id.as_str().to_owned(), rule.rule_id);
        guard.rules.insert(key, rule.clone());
        Ok(rule)
    }

    async fn update_abac_rule(&self, rule: AbacRule) -> Result<AbacRule, ServerError> {
        rule.validate()?;
        let mut guard = self.state.write().await;
        let key = (rule.workspace_id.as_str().to_owned(), rule.rule_id);
        let existing = guard
            .rules
            .get_mut(&key)
            .ok_or_else(|| ServerError::NotFound("ABAC rule not found".to_owned()))?;
        let mut updated = rule;
        updated.created_by = existing.created_by.clone();
        updated.created_at = existing.created_at;
        *existing = updated.clone();
        Ok(updated)
    }

    async fn find_abac_rule(
        &self,
        workspace_id: &WorkspaceId,
        rule_id: Uuid,
    ) -> Result<Option<AbacRule>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .rules
            .get(&(workspace_id.as_str().to_owned(), rule_id))
            .cloned())
    }

    async fn list_abac_rules(
        &self,
        workspace_id: &WorkspaceId,
        include_disabled: bool,
    ) -> Result<Vec<AbacRule>, ServerError> {
        let guard = self.state.read().await;
        let mut out: Vec<AbacRule> = guard
            .rules
            .values()
            .filter(|r| r.workspace_id == *workspace_id && (include_disabled || r.enabled))
            .cloned()
            .collect();
        sort_rules_deterministically(&mut out);
        Ok(out)
    }

    async fn delete_abac_rule(
        &self,
        workspace_id: &WorkspaceId,
        rule_id: Uuid,
    ) -> Result<bool, ServerError> {
        let mut guard = self.state.write().await;
        Ok(guard
            .rules
            .remove(&(workspace_id.as_str().to_owned(), rule_id))
            .is_some())
    }

    async fn replace_workspace_abac_rules(
        &self,
        workspace_id: &WorkspaceId,
        rules: Vec<AbacRule>,
    ) -> Result<Vec<AbacRule>, ServerError> {
        let mut seen_ids = std::collections::HashSet::with_capacity(rules.len());
        for rule in &rules {
            if rule.workspace_id != *workspace_id {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_MISMATCH",
                    message: "all ABAC rules must belong to the target workspace".to_owned(),
                });
            }
            if !seen_ids.insert(rule.rule_id) {
                return Err(ServerError::Conflict {
                    code: "RULE_ALREADY_EXISTS",
                    message: "duplicate rule_id in replacement policy batch".to_owned(),
                });
            }
            rule.validate()?;
        }

        let mut guard = self.state.write().await;
        // Reject colliding rule IDs belonging to a different workspace.
        for rule in &rules {
            if guard
                .rules
                .keys()
                .any(|(ws, id)| ws != workspace_id.as_str() && *id == rule.rule_id)
            {
                return Err(ServerError::Conflict {
                    code: "RULE_ALREADY_EXISTS",
                    message: "rule_id already exists in another workspace".to_owned(),
                });
            }
        }
        guard.rules.retain(|(ws, _), _| ws != workspace_id.as_str());
        for rule in &rules {
            guard.rules.insert(
                (workspace_id.as_str().to_owned(), rule.rule_id),
                rule.clone(),
            );
        }
        let mut sorted = rules;
        sort_rules_deterministically(&mut sorted);
        Ok(sorted)
    }

    async fn has_workspace_authority(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<bool, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .authority_statements
            .get(workspace_id.as_str())
            .is_some_and(|v| !v.is_empty()))
    }

    async fn list_workspace_authority_statements(
        &self,
        workspace_id: &WorkspaceId,
        since_authority_seq: Option<u64>,
    ) -> Result<Vec<WorkspaceAuthorityStatementRecord>, ServerError> {
        let since = since_authority_seq.unwrap_or(0);
        let _ = u64_to_pg_i64(since, "since_authority_seq")?;
        let guard = self.state.read().await;
        let out = guard
            .authority_statements
            .get(workspace_id.as_str())
            .map(|list| {
                list.iter()
                    .filter(|s| s.authority_seq > since)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok(out)
    }

    async fn append_workspace_authority_statement(
        &self,
        req: AppendWorkspaceAuthorityRequest,
    ) -> Result<AppendWorkspaceAuthorityResult, ServerError> {
        // Strict InMemory Lock DAG: Policy (L1) -> KeyVault (L2/L4/L5) -> Identity (L3b).
        let mut guard = self.state.write().await;
        let kv_state = self.linked_key_vault_state().ok_or_else(|| {
            ServerError::Internal(
                "append_workspace_authority_statement requires linked InMemoryKeyVaultStore"
                    .to_owned(),
            )
        })?;
        let mut kv_guard = kv_state.write().await;
        let id_state = self.linked_identity_state().ok_or_else(|| {
            ServerError::Internal(
                "append_workspace_authority_statement requires linked InMemoryIdentityStore"
                    .to_owned(),
            )
        })?;
        let id_guard = id_state.read().await;

        let caller_acct = id_guard
            .accounts_by_id
            .get(req.caller_user_id.as_str())
            .ok_or_else(|| ServerError::NotFound("caller account not found".to_owned()))?;
        if caller_acct.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: caller_acct.status,
            });
        }

        let existing_prev = guard
            .authority_statements
            .get(req.workspace_id.as_str())
            .and_then(|v| v.last())
            .cloned();

        let prev_stmt = match existing_prev.as_ref() {
            Some(prev_rec) => Some(prev_rec.to_statement()?),
            None => None,
        };

        if prev_stmt.is_none() && req.statement.authority_seq != 1 {
            return Err(ServerError::Conflict {
                code: "AUTHORITY_SEQUENCE_CONFLICT",
                message: format!(
                    "expected genesis authority_seq 1, got {}",
                    req.statement.authority_seq
                ),
            });
        }

        // Verify caller's active registered root identity matches `signer_root_pk` for ALL
        // authority_seq >= 1 (blocking post-root-reset revoked RSK authority mutations).
        let caller_root = kv_guard
            .account_root_identities
            .get(req.caller_user_id.as_str())
            .ok_or_else(|| ServerError::NotFoundCoded {
                code: "ROOT_IDENTITY_NOT_FOUND",
                message: "caller must register a root signing identity before updating workspace authority".to_owned(),
            })?;
        if !ct_eq_slice(
            &caller_root.root_signing_pk_ed25519,
            &req.statement.signer_root_pk,
        ) {
            return Err(ServerError::BadRequest {
                code: "WORKSPACE_AUTHORITY_INVALID",
                message: "signer_root_pk does not match caller's active registered root identity"
                    .to_owned(),
            });
        }

        if prev_stmt.is_none() {
            // H-1: Anti-hijack & cross-user enumeration guard on genesis `authority_seq == 1`.
            let caller_is_existing_owner = guard.roles.values().any(|r| {
                r.workspace_id == req.workspace_id
                    && r.resource_id.is_none()
                    && r.revoked_at.is_none()
                    && r.user_id == req.caller_user_id
                    && r.role == WorkspaceRole::Owner
            });
            if !caller_is_existing_owner {
                let has_any_roles = guard
                    .roles
                    .values()
                    .any(|r| r.workspace_id == req.workspace_id);
                let has_any_abac_rules = guard
                    .rules
                    .keys()
                    .any(|(ws, _)| ws == req.workspace_id.as_str());
                let has_any_resources = kv_guard
                    .resources
                    .keys()
                    .any(|(ws, _)| ws == req.workspace_id.as_str());
                if has_any_roles || has_any_abac_rules || has_any_resources {
                    return Err(ServerError::Forbidden(
                        "only an existing active workspace owner may initialize genesis workspace authority on a pre-existing workspace"
                            .to_owned(),
                    ));
                }
                if req.statement.members.len() != 1
                    || req.statement.members[0].user_id != req.caller_user_id.as_str()
                    || authority_role_to_workspace_role(req.statement.members[0].role)
                        != WorkspaceRole::Owner
                {
                    return Err(ServerError::Forbidden(
                        "brand-new self-service genesis workspace authority may only list the caller as Owner; add additional members in a subsequent authority_seq"
                            .to_owned(),
                    ));
                }
            }

            // ADR-005 §3.2.1 rule 2: genesis_wk_version == 1 for brand-new workspaces,
            // or `current_key_version + 1` for pre-ADR-005 migrated workspaces.
            let existing_manifest = find_workspace_manifest_mem(&kv_guard, &req.workspace_id);
            let has_prior_commitments = kv_guard
                .wkek_epoch_commitments
                .keys()
                .any(|(ws, _)| ws == req.workspace_id.as_str());
            if has_prior_commitments {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_AUTHORITY_INVALID",
                    message: "workspace already has WKEK epoch commitments".to_owned(),
                });
            }
            let expected_genesis_wk_version = match existing_manifest {
                Some(manifest) => manifest.current_key_version.checked_add(1).ok_or_else(|| {
                    ServerError::BadRequest {
                        code: "WORKSPACE_AUTHORITY_INVALID",
                        message: "workspace manifest key_version overflow".to_owned(),
                    }
                })?,
                None => 1,
            };
            if req.statement.genesis_wk_version != expected_genesis_wk_version {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_AUTHORITY_INVALID",
                    message: format!(
                        "expected genesis_wk_version {expected_genesis_wk_version}, got {}",
                        req.statement.genesis_wk_version
                    ),
                });
            }
        }

        let computed_hash =
            verify_workspace_authority_transition(prev_stmt.as_ref(), &req.statement)
                .map_err(map_authority_crypto_err)?;
        if !ct_eq_32(&computed_hash, &req.statement_hash) {
            return Err(ServerError::Internal(
                "workspace authority statement hash mismatch".to_owned(),
            ));
        }

        // H-1: Validate non-caller members atomically with uniform 400 WORKSPACE_AUTHORITY_INVALID
        // (no 404 account-existence oracle, no unverified dummy-RPK injection).
        let prev_member_pks: HashMap<&str, &[u8]> = prev_stmt
            .as_ref()
            .map(|p| {
                p.members
                    .iter()
                    .map(|m| (m.user_id.as_str(), m.member_root_pk.as_slice()))
                    .collect()
            })
            .unwrap_or_default();
        for member in &req.statement.members {
            if member.user_id == req.caller_user_id.as_str() {
                continue;
            }
            let is_new_or_rpk_changed = prev_member_pks
                .get(member.user_id.as_str())
                .is_none_or(|prev_pk| !ct_eq_slice(prev_pk, &member.member_root_pk));
            let acct_opt = id_guard.accounts_by_id.get(member.user_id.as_str());
            if is_new_or_rpk_changed {
                let is_active = acct_opt.is_some_and(|a| a.status == AccountStatus::Active);
                let rpk_matches = kv_guard
                    .account_root_identities
                    .get(member.user_id.as_str())
                    .is_some_and(|root| {
                        ct_eq_slice(&root.root_signing_pk_ed25519, &member.member_root_pk)
                    });
                if !is_active || !rpk_matches {
                    return Err(ServerError::BadRequest {
                        code: "WORKSPACE_AUTHORITY_INVALID",
                        message: "one or more workspace authority members are invalid or do not match an active registered root identity"
                            .to_owned(),
                    });
                }
            } else if acct_opt.is_none() {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_AUTHORITY_INVALID",
                    message: "one or more workspace authority members are invalid or do not match an active registered root identity"
                        .to_owned(),
                });
            }
        }

        let issued_at = DateTime::from_timestamp(req.statement.issued_at, 0).ok_or_else(|| {
            ServerError::BadRequest {
                code: "WORKSPACE_AUTHORITY_INVALID",
                message: "issued_at timestamp out of range".to_owned(),
            }
        })?;

        let record = WorkspaceAuthorityStatementRecord {
            workspace_id: req.workspace_id.clone(),
            authority_seq: req.statement.authority_seq,
            genesis_wk_version: req.statement.genesis_wk_version,
            prev_hash: req.statement.prev_hash,
            authority_statement_hash: req.statement_hash,
            signer_user_id: req.caller_user_id.clone(),
            canonical_payload: req.canonical_payload,
            signature_algorithm: req.statement.signature_algorithm,
            signature: *req.statement.signature.as_bytes(),
            pq_signature: req.statement.pq_signature.clone(),
            issued_at,
            recorded_at: req.now,
        };

        // Determine removed workspace-level members BEFORE updating `workspace_roles`,
        // then cascade-revoke ALL active roles (workspace + resource-scoped) for removed members (H-2).
        let new_member_ids: HashSet<&str> = req
            .statement
            .members
            .iter()
            .map(|m| m.user_id.as_str())
            .collect();
        let mut removed_user_id_strings: BTreeSet<String> = BTreeSet::new();
        for binding in guard.roles.values_mut() {
            if binding.workspace_id == req.workspace_id
                && binding.resource_id.is_none()
                && binding.revoked_at.is_none()
                && !new_member_ids.contains(binding.user_id.as_str())
            {
                binding.revoked_at = Some(req.now);
                removed_user_id_strings.insert(binding.user_id.as_str().to_owned());
            }
        }
        if !removed_user_id_strings.is_empty() {
            for binding in guard.roles.values_mut() {
                if binding.workspace_id == req.workspace_id
                    && binding.revoked_at.is_none()
                    && removed_user_id_strings.contains(binding.user_id.as_str())
                {
                    binding.revoked_at = Some(req.now);
                }
            }
        }

        // Upsert every active member from the signed authority statement into workspace_roles.
        for member in &req.statement.members {
            let member_uid = UserId::new(member.user_id.clone())?;
            let key = (
                req.workspace_id.as_str().to_owned(),
                role_scope_sentinel(None),
                member.user_id.clone(),
            );
            guard.roles.insert(
                key,
                WorkspaceRoleAssignment {
                    workspace_id: req.workspace_id.clone(),
                    resource_id: None,
                    user_id: member_uid,
                    role: authority_role_to_workspace_role(member.role),
                    granted_by: req.caller_user_id.clone(),
                    granted_at: req.now,
                    revoked_at: None,
                },
            );
        }

        guard
            .authority_statements
            .entry(req.workspace_id.as_str().to_owned())
            .or_default()
            .push(record.clone());

        drop(id_guard);

        // Revoke active envelopes for removed members in this workspace and mark manifest stale.
        let mut revoked_envelopes = 0u64;
        let mut wkek_marked_stale = false;
        if !removed_user_id_strings.is_empty() {
            for env in kv_guard.envelopes.values_mut() {
                if env.workspace_id == req.workspace_id
                    && env.status == WrappedEnvelopeStatus::Active
                    && removed_user_id_strings.contains(env.recipient_user_id.as_str())
                {
                    env.status = WrappedEnvelopeStatus::Revoked;
                    env.revoked_at = Some(req.now);
                    revoked_envelopes += 1;
                }
            }
            if mark_workspace_manifest_stale_mem(
                &mut kv_guard,
                &req.workspace_id,
                WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                req.now,
            ) {
                wkek_marked_stale = true;
            }
        }

        // Release edit leases for BOTH removed members AND members downgraded to Viewer
        // (preserving leases on resources where a retained Viewer holds an active resource-scoped edit role).
        let mut lease_evict_users: HashSet<&str> =
            removed_user_id_strings.iter().map(String::as_str).collect();
        for member in &req.statement.members {
            if !authority_role_to_workspace_role(member.role)
                .allows_action(PolicyAction::KeyUnwrapEdit)
            {
                lease_evict_users.insert(member.user_id.as_str());
            }
        }
        delete_edit_leases_without_resource_edit_role_mem(
            &guard,
            &mut kv_guard,
            &req.workspace_id,
            &lease_evict_users,
        );

        let removed_user_ids = removed_user_id_strings
            .into_iter()
            .map(|uid| UserId::new(uid).map_err(ServerError::from))
            .collect::<Result<Vec<_>, _>>()?;
        let affected_stale_workspace_ids = if wkek_marked_stale {
            vec![req.workspace_id]
        } else {
            Vec::new()
        };

        Ok(AppendWorkspaceAuthorityResult {
            statement: record,
            removed_user_ids,
            revoked_envelopes,
            wkek_marked_stale,
            affected_stale_workspace_ids,
        })
    }

    async fn user_appeared_in_workspace_authority_history(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
    ) -> Result<bool, ServerError> {
        let guard = self.state.read().await;
        let Some(stmts) = guard.authority_statements.get(workspace_id.as_str()) else {
            return Ok(false);
        };
        for rec in stmts {
            let stmt = rec.to_statement()?;
            if stmt.members.iter().any(|m| m.user_id == user_id.as_str()) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Debug, Default)]
struct MemoryKeyVaultState {
    devices: HashMap<String, DevicePublicKeyRecord>,
    /// Key: `(workspace_id, resource_id)`
    resources: HashMap<(String, String), OpaqueResourceRecord>,
    /// Key: `envelope_id`
    envelopes: HashMap<Uuid, WrappedKeyEnvelopeRecord>,
    /// Key: `wrapped_dek_id`
    workspace_wrapped_deks: HashMap<Uuid, WorkspaceWrappedDekRecord>,
    /// Key: `user_id`
    account_root_identities: HashMap<String, AccountRootIdentityRecord>,
    /// Key: `(user_id, root_generation)`, ordered by `roster_seq ASC` (1, 2, ...).
    device_roster_statements: HashMap<(String, u64), Vec<DeviceRosterStatementRecord>>,
    /// Key: `(workspace_id, wk_version)`
    wkek_epoch_commitments: HashMap<(String, u32), WkekEpochCommitmentRecord>,
    /// Key: `(workspace_id, resource_id)`
    edit_leases: HashMap<(String, String), DocumentEditLeaseRecord>,
}

fn delete_edit_leases_for_device_mem(kv: &mut MemoryKeyVaultState, device_id: &DeviceId) {
    kv.edit_leases
        .retain(|_, lease| lease.holder_device_id != *device_id);
}

fn delete_edit_leases_for_user_mem(kv: &mut MemoryKeyVaultState, user_id: &UserId) {
    kv.edit_leases
        .retain(|_, lease| lease.holder_user_id != *user_id);
}

fn delete_edit_leases_for_user_device_mem(
    kv: &mut MemoryKeyVaultState,
    user_id: &UserId,
    device_id: &DeviceId,
) {
    kv.edit_leases.retain(|_, lease| {
        !(lease.holder_user_id == *user_id && lease.holder_device_id == *device_id)
    });
}

fn delete_edit_leases_for_user_devices_mem(
    kv: &mut MemoryKeyVaultState,
    user_id: &UserId,
    device_ids: &HashSet<String>,
) {
    if device_ids.is_empty() {
        return;
    }
    kv.edit_leases.retain(|_, lease| {
        !(lease.holder_user_id == *user_id && device_ids.contains(lease.holder_device_id.as_str()))
    });
}

fn delete_edit_leases_for_user_in_workspace_mem(
    kv: &mut MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    user_id: &UserId,
) {
    kv.edit_leases.retain(|(ws, _), lease| {
        !(ws == workspace_id.as_str() && lease.holder_user_id == *user_id)
    });
}

fn delete_edit_leases_without_resource_edit_role_mem(
    policy: &MemoryPolicyState,
    kv: &mut MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    user_ids: &HashSet<&str>,
) {
    if user_ids.is_empty() {
        return;
    }
    kv.edit_leases.retain(|(ws, res), lease| {
        if ws != workspace_id.as_str() || !user_ids.contains(lease.holder_user_id.as_str()) {
            return true;
        }
        let res_role_key = (
            ws.clone(),
            res.clone(),
            lease.holder_user_id.as_str().to_owned(),
        );
        policy.roles.get(&res_role_key).is_some_and(|r| {
            r.revoked_at.is_none() && r.role.allows_action(PolicyAction::KeyUnwrapEdit)
        })
    });
}

fn delete_edit_lease_for_resource_if_no_workspace_edit_role_mem(
    policy: &MemoryPolicyState,
    kv: &mut MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    user_id: &UserId,
) {
    let ws_role_key = (
        workspace_id.as_str().to_owned(),
        role_scope_sentinel(None),
        user_id.as_str().to_owned(),
    );
    let has_ws_edit_role = policy.roles.get(&ws_role_key).is_some_and(|r| {
        r.revoked_at.is_none() && r.role.allows_action(PolicyAction::KeyUnwrapEdit)
    });
    if has_ws_edit_role {
        return;
    }
    let lease_key = (
        workspace_id.as_str().to_owned(),
        resource_id.as_str().to_owned(),
    );
    if kv
        .edit_leases
        .get(&lease_key)
        .is_some_and(|l| l.holder_user_id == *user_id)
    {
        kv.edit_leases.remove(&lease_key);
    }
}

struct EditLeaseAuthCheck<'a> {
    workspace_id: &'a WorkspaceId,
    resource_id: &'a ResourceId,
    user_id: &'a UserId,
    device_id: &'a DeviceId,
    session_id: Uuid,
    require_ws_manage: bool,
    step_up_assertion_id: Option<Uuid>,
    now: DateTime<Utc>,
}

fn verify_in_memory_edit_lease_auth(
    policy_guard: &MemoryPolicyState,
    kv_guard: &MemoryKeyVaultState,
    id_guard: &MemoryState,
    check: &EditLeaseAuthCheck<'_>,
) -> Result<(), ServerError> {
    // 1. Level 1 (`workspace_roles`): checked BEFORE Level 3 to preserve 403-before-404.
    let ws_key = (
        check.workspace_id.as_str().to_owned(),
        role_scope_sentinel(None),
        check.user_id.as_str().to_owned(),
    );
    let res_key_role = (
        check.workspace_id.as_str().to_owned(),
        role_scope_sentinel(Some(check.resource_id)),
        check.user_id.as_str().to_owned(),
    );
    let ws_role = policy_guard
        .roles
        .get(&ws_key)
        .filter(|r| r.revoked_at.is_none())
        .map(|r| r.role);
    let res_role = policy_guard
        .roles
        .get(&res_key_role)
        .filter(|r| r.revoked_at.is_none())
        .map(|r| r.role);

    if check.require_ws_manage {
        if ws_role.is_none() && res_role.is_none() {
            return Err(ServerError::PolicyDenied {
                code: "NO_ROLE_ASSIGNMENT",
                message: "policy denied workspace_manage: NO_ROLE_ASSIGNMENT".to_owned(),
            });
        }
        if !matches!(ws_role, Some(WorkspaceRole::Owner | WorkspaceRole::Admin)) {
            return Err(ServerError::PolicyDenied {
                code: "ROLE_INSUFFICIENT",
                message: "policy denied workspace_manage: ROLE_INSUFFICIENT".to_owned(),
            });
        }
    } else {
        match [ws_role, res_role].into_iter().flatten().max() {
            None => {
                return Err(ServerError::PolicyDenied {
                    code: "NO_ROLE_ASSIGNMENT",
                    message: "policy denied key_unwrap_edit: NO_ROLE_ASSIGNMENT".to_owned(),
                });
            }
            Some(role) if !role.allows_action(PolicyAction::KeyUnwrapEdit) => {
                return Err(ServerError::PolicyDenied {
                    code: "ROLE_INSUFFICIENT",
                    message: "policy denied key_unwrap_edit: ROLE_INSUFFICIENT".to_owned(),
                });
            }
            Some(_) => {}
        }
    }

    // 2. Level 3 (`opaque_resources`).
    let key = (
        check.workspace_id.as_str().to_owned(),
        check.resource_id.as_str().to_owned(),
    );
    if !kv_guard.resources.contains_key(&key) {
        return Err(ServerError::NotFound(
            "opaque resource not found".to_owned(),
        ));
    }

    // 3. Level 3b (`accounts`).
    let acct = id_guard
        .accounts_by_id
        .get(check.user_id.as_str())
        .ok_or(ServerError::SessionInvalid)?;
    if acct.status != AccountStatus::Active {
        return Err(ServerError::AccountInactive {
            status: acct.status,
        });
    }

    // 4. Level 4 (`device_public_keys`).
    let device = kv_guard
        .devices
        .get(check.device_id.as_str())
        .ok_or(ServerError::DpopDeviceRevoked)?;
    if device.user_id != *check.user_id || device.status != DeviceKeyStatus::Active {
        return Err(ServerError::DpopDeviceRevoked);
    }

    // 5 & 6. Level 5a (`sessions`) + Level 5a' (`step_up_assertions`).
    verify_in_memory_edit_lease_session_and_step_up(id_guard, check)
}

fn verify_in_memory_edit_lease_session_and_step_up(
    id_guard: &MemoryState,
    check: &EditLeaseAuthCheck<'_>,
) -> Result<(), ServerError> {
    let session = id_guard
        .sessions_by_id
        .get(&check.session_id)
        .ok_or(ServerError::SessionInvalid)?;
    if session.user_id != *check.user_id {
        return Err(ServerError::SessionInvalid);
    }
    if session.revoked_at.is_some() {
        return Err(ServerError::SessionRevoked);
    }
    if check.now >= truncate_to_micros(session.access_expires_at) {
        return Err(ServerError::SessionExpired);
    }
    if session.device_id.as_ref() != Some(check.device_id) {
        return Err(ServerError::DpopSessionDeviceMismatch);
    }

    if check.require_ws_manage {
        let Some(assertion_id) = check.step_up_assertion_id else {
            return Err(ServerError::TotpStepUpInvalid);
        };
        let step_up = id_guard
            .step_ups_by_hash
            .values()
            .find(|s| s.assertion_id == assertion_id)
            .ok_or(ServerError::TotpStepUpInvalid)?;
        if step_up.user_id != *check.user_id
            || step_up.session_id != check.session_id
            || step_up.revoked_at.is_some()
        {
            return Err(ServerError::TotpStepUpInvalid);
        }
        if check.now >= truncate_to_micros(step_up.expires_at) {
            return Err(ServerError::TotpStepUpExpired);
        }
    }

    Ok(())
}

fn prune_expired_edit_leases_mem(kv: &mut MemoryKeyVaultState, now: DateTime<Utc>) -> u64 {
    let now = truncate_to_micros(now);
    let batch_limit = usize::try_from(EDIT_LEASE_PRUNE_BATCH_LIMIT).unwrap_or(usize::MAX);
    let mut expired: Vec<(DateTime<Utc>, String, String)> = kv
        .edit_leases
        .iter()
        .filter(|(_, lease)| lease.expires_at <= now)
        .map(|((ws, res), lease)| (lease.expires_at, ws.clone(), res.clone()))
        .collect();
    expired.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut removed = 0u64;
    for (_, ws, res) in expired.into_iter().take(batch_limit) {
        if kv.edit_leases.remove(&(ws, res)).is_some() {
            removed += 1;
        }
    }
    removed
}

fn maybe_prune_expired_edit_leases_mem_locked(
    last_prune: &AtomicI64,
    kv: &mut MemoryKeyVaultState,
    now: DateTime<Utc>,
) {
    let now_secs = now.timestamp();
    let prev = last_prune.load(Ordering::Relaxed);
    if now_secs.saturating_sub(prev) < EDIT_LEASE_PRUNE_INTERVAL_SECS {
        return;
    }
    if last_prune
        .compare_exchange(prev, now_secs, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
        let _ = prune_expired_edit_leases_mem(kv, now);
    }
}

/// Thread-safe in-memory [`KeyVaultStore`] enforcing identical uniqueness,
/// version monotonicity, and cascade-revocation invariants as PostgreSQL.
#[derive(Debug)]
pub struct InMemoryKeyVaultStore {
    state: Arc<RwLock<MemoryKeyVaultState>>,
    max_devices_per_user: usize,
    linked_identity: std::sync::RwLock<Option<Weak<RwLock<MemoryState>>>>,
    linked_policy: std::sync::RwLock<Option<Weak<RwLock<MemoryPolicyState>>>>,
    last_lease_prune_unix_secs: Arc<AtomicI64>,
}

impl Default for InMemoryKeyVaultStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryKeyVaultStore {
    /// Creates an empty in-memory key vault store with the default per-user device quota.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_devices_per_user(DEFAULT_MAX_DEVICES_PER_USER)
    }

    /// Creates an empty in-memory key vault store enforcing an explicit per-user
    /// registered device quota (clamped to at least 1).
    #[must_use]
    pub fn with_max_devices_per_user(max_devices_per_user: usize) -> Self {
        Self {
            state: Arc::new(RwLock::new(MemoryKeyVaultState::default())),
            max_devices_per_user: max_devices_per_user.max(1),
            linked_identity: std::sync::RwLock::new(None),
            linked_policy: std::sync::RwLock::new(None),
            last_lease_prune_unix_secs: Arc::new(AtomicI64::new(i64::MIN)),
        }
    }

    /// Deletes up to `EDIT_LEASE_PRUNE_BATCH_LIMIT` (500) expired rows (`expires_at <= now`)
    /// from the in-memory edit-lease map, matching PostgreSQL's bounded prune semantics.
    pub async fn prune_expired_edit_leases(&self, now: DateTime<Utc>) -> Result<u64, ServerError> {
        let mut guard = self.state.write().await;
        Ok(prune_expired_edit_leases_mem(&mut guard, now))
    }

    async fn maybe_prune_expired_edit_leases(&self, now: DateTime<Utc>) {
        let now_secs = now.timestamp();
        let prev = self.last_lease_prune_unix_secs.load(Ordering::Relaxed);
        if now_secs.saturating_sub(prev) < EDIT_LEASE_PRUNE_INTERVAL_SECS {
            return;
        }
        if self
            .last_lease_prune_unix_secs
            .compare_exchange(prev, now_secs, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let mut guard = self.state.write().await;
            let _ = prune_expired_edit_leases_mem(&mut guard, now);
        }
    }

    fn linked_identity_state(&self) -> Option<Arc<RwLock<MemoryState>>> {
        self.linked_identity
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
    }

    fn linked_policy_state(&self) -> Option<Arc<RwLock<MemoryPolicyState>>> {
        self.linked_policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
    }
}

fn ensure_wkek_epoch_not_stale(
    workspace_id: &WorkspaceId,
    status: WkekEpochStatus,
    reason: Option<&str>,
) -> Result<(), ServerError> {
    if status == WkekEpochStatus::Stale {
        let reason_suffix = reason
            .map(|r| format!(" (reason: {r})"))
            .unwrap_or_default();
        return Err(ServerError::Conflict {
            code: "WKEK_EPOCH_STALE",
            message: format!(
                "workspace `{workspace_id}` WKEK epoch is stale after a recent revocation{reason_suffix}; rotate the workspace key (`veil workspace rotate-wkek`) before writing team-pool documents or sharing workspace keys"
            ),
        });
    }
    Ok(())
}

fn mark_workspace_manifest_stale_mem(
    state: &mut MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    reason: &str,
    now: DateTime<Utc>,
) -> bool {
    let ws = workspace_id.as_str();
    let canonical_key = (ws.to_owned(), WORKSPACE_MANIFEST_RESOURCE_ID.to_owned());
    let legacy_key = (
        ws.to_owned(),
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
    );
    let target_key = if state.resources.contains_key(&canonical_key) {
        Some(canonical_key)
    } else if state.resources.contains_key(&legacy_key) {
        Some(legacy_key)
    } else {
        None
    };
    if let Some(key) = target_key
        && let Some(manifest) = state.resources.get_mut(&key)
    {
        if manifest.wkek_epoch_status != WkekEpochStatus::Stale {
            manifest.wkek_epoch_status = WkekEpochStatus::Stale;
            manifest.wkek_stale_reason = Some(reason.to_owned());
            manifest.wkek_stale_since = Some(now);
            manifest.updated_at = now;
        }
        return true;
    }
    false
}

fn find_workspace_manifest_mem<'a>(
    state: &'a MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
) -> Option<&'a OpaqueResourceRecord> {
    let ws = workspace_id.as_str();
    state
        .resources
        .get(&(ws.to_owned(), WORKSPACE_MANIFEST_RESOURCE_ID.to_owned()))
        .or_else(|| {
            state.resources.get(&(
                ws.to_owned(),
                LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            ))
        })
}

fn blob_commitment_u64_to_pg_i64(value: u64, field: &'static str) -> Result<i64, ServerError> {
    if value == 0 {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: format!("{field} must be >= 1"),
        });
    }
    i64::try_from(value).map_err(|_| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: format!("{field} must fit in 64-bit signed integer"),
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_blob_commitment_mem(
    policy: &MemoryPolicyState,
    kv: &MemoryKeyVaultState,
    id: &MemoryState,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    key_version: u32,
    blob_id: &BlobId,
    prev_blob_sha256: [u8; 32],
    submission: &BlobCommitmentSubmission,
    require_admin_or_owner: bool,
) -> Result<(), ServerError> {
    let signer_account = id
        .accounts_by_id
        .get(submission.signer_user_id.as_str())
        .ok_or_else(|| ServerError::NotFound("signer account not found".to_owned()))?;
    if signer_account.status != AccountStatus::Active {
        return Err(ServerError::AccountInactive {
            status: signer_account.status,
        });
    }

    let authority_list = policy
        .authority_statements
        .get(workspace_id.as_str())
        .filter(|list| !list.is_empty())
        .ok_or_else(|| ServerError::Conflict {
            code: "SIGNED_AUTHORITY_REQUIRED",
            message:
                "workspace must have a signed authority chain before committing blob freshness"
                    .to_owned(),
        })?;
    let _ = blob_commitment_u64_to_pg_i64(submission.authority_seq, "commitment_authority_seq")?;
    let authority_rec = authority_list
        .iter()
        .find(|s| s.authority_seq == submission.authority_seq)
        .ok_or_else(|| ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: format!(
                "referenced workspace authority_seq {} not found",
                submission.authority_seq
            ),
        })?;
    let authority_stmt = authority_rec.to_statement()?;
    let latest_authority_rec = authority_list.last().ok_or_else(|| ServerError::Conflict {
        code: "SIGNED_AUTHORITY_REQUIRED",
        message: "workspace must have a signed authority chain before committing blob freshness"
            .to_owned(),
    })?;
    let latest_authority_stmt = latest_authority_rec.to_statement()?;
    let signer_root = kv
        .account_root_identities
        .get(submission.signer_user_id.as_str());

    let _ = blob_commitment_u64_to_pg_i64(
        submission.signer_root_generation,
        "commitment_signer_root_generation",
    )?;
    let _ = blob_commitment_u64_to_pg_i64(
        submission.signer_roster_seq,
        "commitment_signer_roster_seq",
    )?;

    let roster_at_seq = kv
        .device_roster_statements
        .get(&(
            submission.signer_user_id.as_str().to_owned(),
            submission.signer_root_generation,
        ))
        .and_then(|list| {
            list.iter()
                .find(|r| r.roster_seq == submission.signer_roster_seq)
        })
        .map(DeviceRosterStatementRecord::to_statement)
        .transpose()?;
    let latest_roster = kv
        .device_roster_statements
        .get(&(
            submission.signer_user_id.as_str().to_owned(),
            submission.signer_root_generation,
        ))
        .and_then(|list| list.last())
        .map(DeviceRosterStatementRecord::to_statement)
        .transpose()?;
    let signer_db_device = kv.devices.get(submission.signer_device_id.as_str());

    verify_blob_commitment_cryptographic_binding(
        workspace_id,
        resource_id,
        key_version,
        blob_id,
        prev_blob_sha256,
        submission,
        require_admin_or_owner,
        &authority_stmt,
        &latest_authority_stmt,
        signer_root,
        roster_at_seq.as_ref(),
        latest_roster.as_ref(),
        signer_db_device,
    )
}

#[allow(clippy::too_many_lines)]
fn verify_and_build_wkek_commitment_mem(
    policy: &MemoryPolicyState,
    kv: &MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    target_wk_version: u32,
    active_envelopes: &[WrappedKeyEnvelopeRecord],
    submission: &WkekCommitmentSubmission,
) -> Result<WkekEpochCommitmentRecord, ServerError> {
    let c = &submission.commitment;
    if c.workspace_id != workspace_id.as_str() {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "WKEK commitment workspace_id does not match target workspace".to_owned(),
        });
    }
    if c.signer_user_id != submission.caller_user_id.as_str() {
        return Err(ServerError::Forbidden(
            "WKEK commitment signer_user_id must match authenticated caller".to_owned(),
        ));
    }
    if c.wk_version != target_wk_version {
        return Err(ServerError::Conflict {
            code: "WKEK_COMMITMENT_CONFLICT",
            message: format!(
                "WKEK commitment wk_version {} does not match target manifest key_version {target_wk_version}",
                c.wk_version
            ),
        });
    }
    if kv
        .wkek_epoch_commitments
        .contains_key(&(workspace_id.as_str().to_owned(), c.wk_version))
    {
        return Err(ServerError::Conflict {
            code: "WKEK_COMMITMENT_CONFLICT",
            message: format!(
                "a WKEK epoch commitment already exists for workspace `{workspace_id}` wk_version {}",
                c.wk_version
            ),
        });
    }

    let authority_list = policy
        .authority_statements
        .get(workspace_id.as_str())
        .filter(|list| !list.is_empty())
        .ok_or_else(|| ServerError::Conflict {
            code: "SIGNED_AUTHORITY_REQUIRED",
            message: "workspace must have a signed authority chain before committing WKEK epochs"
                .to_owned(),
        })?;
    let genesis_wk_version = authority_list[0].genesis_wk_version;
    let authority_rec = authority_list
        .iter()
        .find(|s| s.authority_seq == c.authority_seq)
        .ok_or_else(|| ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: format!(
                "referenced workspace authority_seq {} not found",
                c.authority_seq
            ),
        })?;
    let authority_stmt = authority_rec.to_statement()?;
    let latest_authority_rec = authority_list.last().ok_or_else(|| ServerError::Conflict {
        code: "SIGNED_AUTHORITY_REQUIRED",
        message: "workspace must have a signed authority chain before committing WKEK epochs"
            .to_owned(),
    })?;
    let latest_authority_stmt = latest_authority_rec.to_statement()?;
    let signer_root = kv.account_root_identities.get(c.signer_user_id.as_str());

    let (signer_roster_at_seq, signer_latest_roster, signer_db_device) = if c.signer_roster_seq >= 1
    {
        let roster_at_seq = kv
            .device_roster_statements
            .get(&(c.signer_user_id.clone(), c.signer_root_generation))
            .and_then(|list| list.iter().find(|r| r.roster_seq == c.signer_roster_seq))
            .map(DeviceRosterStatementRecord::to_statement)
            .transpose()?;
        let latest_roster = kv
            .device_roster_statements
            .get(&(c.signer_user_id.clone(), c.signer_root_generation))
            .and_then(|list| list.last())
            .map(DeviceRosterStatementRecord::to_statement)
            .transpose()?;
        let db_dev = c
            .signer_device_id
            .as_deref()
            .and_then(|id| kv.devices.get(id));
        (roster_at_seq, latest_roster, db_dev)
    } else {
        (None, None, None)
    };

    let signer_vk = resolve_wkek_commitment_signer_vk(
        c,
        submission.caller_device_id.as_ref(),
        &authority_stmt,
        &authority_rec.authority_statement_hash,
        &latest_authority_stmt,
        signer_root,
        signer_roster_at_seq.as_ref(),
        signer_latest_roster.as_ref(),
        signer_db_device,
    )?;

    let prev_rec = kv
        .wkek_epoch_commitments
        .iter()
        .filter(|((ws, _), _)| ws == workspace_id.as_str())
        .max_by_key(|((_, ver), _)| *ver)
        .map(|(_, rec)| rec);
    let prev_commitment = prev_rec
        .map(WkekEpochCommitmentRecord::to_commitment)
        .transpose()?;

    let computed_hash = verify_wkek_epoch_commitment_transition(
        genesis_wk_version,
        prev_commitment.as_ref(),
        c,
        &signer_vk,
    )
    .map_err(map_wkek_crypto_err)?;
    if !ct_eq_32(&computed_hash, &submission.commitment_hash) {
        return Err(ServerError::Internal(
            "WKEK commitment hash mismatch".to_owned(),
        ));
    }

    verify_wkek_commitment_envelope_binding(
        c,
        active_envelopes,
        &kv.devices,
        submission.require_strict_pq,
    )?;

    let issued_at =
        DateTime::from_timestamp(c.issued_at, 0).ok_or_else(|| ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "issued_at timestamp out of range".to_owned(),
        })?;
    let signer_device_id = c
        .signer_device_id
        .as_deref()
        .map(|id| DeviceId::new(id.to_owned()))
        .transpose()?;

    Ok(WkekEpochCommitmentRecord {
        workspace_id: workspace_id.clone(),
        wk_version: c.wk_version,
        prev_commitment_hash: c.prev_commitment_hash,
        commitment_hash: submission.commitment_hash,
        authority_seq: c.authority_seq,
        authority_statement_hash: c.authority_statement_hash,
        wkek_key_commitment: c.wkek_key_commitment,
        recipient_devices_hash: c.recipient_devices_hash,
        wrap_posture: c.wrap_posture,
        payload_cipher_suite: c.payload_cipher_suite,
        signer_user_id: submission.caller_user_id.clone(),
        signer_root_generation: c.signer_root_generation,
        signer_roster_seq: c.signer_roster_seq,
        signer_device_id,
        canonical_payload: submission.canonical_payload.clone(),
        signature_algorithm: c.signature_algorithm,
        signature: *c.signature.as_bytes(),
        pq_signature: c.pq_signature.clone(),
        issued_at,
        recorded_at: submission.now,
    })
}

fn other_manifest_alias(resource_id: &str) -> Option<&'static str> {
    if resource_id == WORKSPACE_MANIFEST_RESOURCE_ID {
        Some(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    } else if resource_id == LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID {
        Some(WORKSPACE_MANIFEST_RESOURCE_ID)
    } else {
        None
    }
}

fn validate_wk_version_against_manifest(
    active_wk_version: Option<u32>,
    requested_wk_version: u32,
) -> Result<(), ServerError> {
    let Some(active) = active_wk_version else {
        return Err(ServerError::Conflict {
            code: "WORKSPACE_KEY_NOT_INITIALIZED",
            message: "workspace manifest key (WKEK) is not initialized for this workspace"
                .to_owned(),
        });
    };
    if requested_wk_version < active {
        return Err(ServerError::Conflict {
            code: "STALE_WORKSPACE_KEY_VERSION",
            message: format!(
                "workspace_wrapped_dek wk_version {requested_wk_version} is stale; current workspace wk_version is {active}"
            ),
        });
    }
    if requested_wk_version > active {
        return Err(ServerError::Conflict {
            code: "UNKNOWN_WORKSPACE_KEY_VERSION",
            message: format!(
                "workspace_wrapped_dek wk_version {requested_wk_version} exceeds current workspace wk_version {active}"
            ),
        });
    }
    Ok(())
}

fn memory_workspace_wkek_epoch_state(
    state: &MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
) -> Option<WorkspaceWkekEpochState> {
    let ws = workspace_id.as_str();
    state
        .resources
        .get(&(ws.to_owned(), WORKSPACE_MANIFEST_RESOURCE_ID.to_owned()))
        .or_else(|| {
            state.resources.get(&(
                ws.to_owned(),
                LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            ))
        })
        .map(OpaqueResourceRecord::wkek_epoch_state)
}

fn memory_workspace_current_wk_version(
    state: &MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
) -> Option<u32> {
    memory_workspace_wkek_epoch_state(state, workspace_id).map(|s| s.wk_version)
}

fn ensure_memory_wkek_pq_hybrid_only(
    state: &MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    wk_version: u32,
) -> Result<(), ServerError> {
    let mut has_active_pq_hybrid = false;
    let mut has_any_classical = false;
    for env in state.envelopes.values() {
        if env.workspace_id == *workspace_id
            && is_workspace_manifest_resource_id(env.resource_id.as_str())
            && env.key_version == wk_version
        {
            if !env.wrap_algorithm.is_hybrid() {
                has_any_classical = true;
            } else if env.status == WrappedEnvelopeStatus::Active && env.revoked_at.is_none() {
                has_active_pq_hybrid = true;
            }
        }
    }
    if has_any_classical {
        return Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            message: format!(
                "workspace `{workspace_id}` WKEK v{wk_version} has classical key envelopes (active or previously revoked, leaving this WKEK version exposed to HNDL); rotate the workspace key (`veil workspace rotate-wkek`) to a fresh Post-Quantum Hybrid `x25519-mlkem768` version before writing team-pool documents"
            ),
        });
    }
    if !has_active_pq_hybrid {
        return Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            message: format!(
                "workspace `{workspace_id}` WKEK v{wk_version} has no active Post-Quantum Hybrid `x25519-mlkem768` key envelopes; rotate the workspace key (`veil workspace rotate-wkek`) before writing team-pool documents"
            ),
        });
    }
    Ok(())
}

fn ensure_no_conflicting_manifest_alias_mem(
    state: &MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
) -> Result<(), ServerError> {
    if let Some(other) = other_manifest_alias(resource_id.as_str())
        && state
            .resources
            .contains_key(&(workspace_id.as_str().to_owned(), other.to_owned()))
    {
        return Err(ServerError::Conflict {
            code: "WORKSPACE_MANIFEST_ALREADY_EXISTS",
            message: format!(
                "a workspace manifest resource (`{other}`) already exists for this workspace"
            ),
        });
    }
    Ok(())
}

fn ensure_active_workspace_wrapped_dek_status(
    wrapped_dek: &WorkspaceWrappedDekRecord,
) -> Result<(), ServerError> {
    if wrapped_dek.status != WrappedEnvelopeStatus::Active {
        return Err(ServerError::BadRequest {
            code: "INVALID_WORKSPACE_WRAPPED_DEK",
            message: "workspace_wrapped_dek must have status `active`".to_owned(),
        });
    }
    Ok(())
}

fn ensure_not_team_pool_version_mem(
    state: &MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    key_version: u32,
) -> Result<(), ServerError> {
    let has_wwd_for_version = state.workspace_wrapped_deks.values().any(|rec| {
        rec.workspace_id == *workspace_id
            && rec.resource_id == *resource_id
            && rec.key_version == key_version
    });
    if has_wwd_for_version {
        return Err(ServerError::Conflict {
            code: "TEAM_POOL_RESOURCE_SHARE_CONFLICT",
            message: "cannot add per-device envelopes to a team-pool workspace_wrapped_dek resource version; onboard teammates via workspace WKEK or rotate to restricted mode"
                .to_owned(),
        });
    }
    Ok(())
}

fn sort_workspace_wrapped_deks(records: &mut [WorkspaceWrappedDekRecord]) {
    records.sort_by(|a, b| {
        b.key_version
            .cmp(&a.key_version)
            .then_with(|| a.wrapped_dek_id.cmp(&b.wrapped_dek_id))
    });
}

fn validate_envelope_for_state(
    state: &MemoryKeyVaultState,
    envelope: &WrappedKeyEnvelopeRecord,
    expected_key_version: u32,
) -> Result<(), ServerError> {
    validate_wrapped_envelope(envelope)?;
    if envelope.key_version < expected_key_version {
        return Err(ServerError::Conflict {
            code: "KEY_VERSION_ROLLBACK",
            message: format!(
                "envelope key_version {} is older than current resource key_version {}",
                envelope.key_version, expected_key_version
            ),
        });
    }
    if envelope.key_version > expected_key_version {
        return Err(ServerError::Conflict {
            code: "KEY_VERSION_MISMATCH",
            message: format!(
                "envelope key_version {} does not match current resource key_version {}; use rotate_resource_keys to advance versions",
                envelope.key_version, expected_key_version
            ),
        });
    }
    let device = state
        .devices
        .get(envelope.recipient_device_id.as_str())
        .ok_or_else(|| ServerError::NotFound("recipient device key not found".to_owned()))?;
    if device.user_id != envelope.recipient_user_id {
        return Err(ServerError::Conflict {
            code: "DEVICE_OWNERSHIP_MISMATCH",
            message: "recipient_device_id does not belong to recipient_user_id".to_owned(),
        });
    }
    if device.status != DeviceKeyStatus::Active {
        return Err(ServerError::Conflict {
            code: "DEVICE_KEY_REVOKED",
            message: "cannot store wrapped key envelope for a revoked device".to_owned(),
        });
    }
    validate_envelope_device_algorithm_compatibility(device.algorithm, envelope.wrap_algorithm)?;
    if let Some(existing) = state.envelopes.values().find(|existing| {
        existing.workspace_id == envelope.workspace_id
            && existing.resource_id == envelope.resource_id
            && existing.recipient_device_id == envelope.recipient_device_id
            && existing.key_version == envelope.key_version
    }) {
        if existing.status == WrappedEnvelopeStatus::Revoked {
            return Err(ServerError::Conflict {
                code: "ENVELOPE_REVOKED_AT_VERSION",
                message: "an envelope for this resource, device, and key_version was previously revoked; rotate the resource or workspace key version before re-granting access"
                    .to_owned(),
            });
        }
        return Err(ServerError::Conflict {
            code: "ENVELOPE_VERSION_CONFLICT",
            message: "an envelope already exists for this resource, device, and key_version"
                .to_owned(),
        });
    }
    Ok(())
}

fn sort_envelopes(envelopes: &mut [WrappedKeyEnvelopeRecord]) {
    envelopes.sort_by(|a, b| {
        b.key_version
            .cmp(&a.key_version)
            .then_with(|| a.envelope_id.cmp(&b.envelope_id))
    });
}

#[async_trait]
#[allow(clippy::too_many_lines)]
impl KeyVaultStore for InMemoryKeyVaultStore {
    fn as_in_memory_key_vault_store(&self) -> Option<&InMemoryKeyVaultStore> {
        Some(self)
    }

    async fn register_device_key(
        &self,
        mut record: DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        validate_device_record(&record)?;
        let mut guard = self.state.write().await;
        // ADR-005 §3.1.3 / #124: Once `account_root_identities` exists for `user_id`,
        // all new enrollments MUST carry an Ed25519 DPoP key and enter `pending_approval`
        // atomically under the store write lock (eliminating any TOCTOU with `/v1/identity/root`).
        if guard
            .account_root_identities
            .contains_key(record.user_id.as_str())
        {
            if record.public_key_ed25519.is_none() {
                return Err(ServerError::DpopProofMissing);
            }
            if record.status == DeviceKeyStatus::Active {
                record.status = DeviceKeyStatus::PendingApproval;
            }
        }
        // Enforce per-user device quota BEFORE checking duplicate device_id so callers
        // at quota cannot probe whether an arbitrary foreign device_id exists.
        let user_device_count = guard
            .devices
            .values()
            .filter(|d| d.user_id == record.user_id)
            .count();
        if user_device_count >= self.max_devices_per_user {
            return Err(ServerError::Conflict {
                code: "DEVICE_QUOTA_EXCEEDED",
                message: format!(
                    "account has reached the maximum of {} registered devices",
                    self.max_devices_per_user
                ),
            });
        }
        // Normalize own-duplicate and foreign-duplicate conflicts identically so callers
        // cannot distinguish foreign device ownership from duplicate registration.
        if guard.devices.contains_key(record.device_id.as_str()) {
            return Err(ServerError::Conflict {
                code: "DEVICE_ID_CONFLICT",
                message: "device_id is already registered".to_owned(),
            });
        }
        guard
            .devices
            .insert(record.device_id.as_str().to_owned(), record.clone());
        Ok(record)
    }

    async fn find_device_key(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<DevicePublicKeyRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard.devices.get(device_id.as_str()).cloned())
    }

    async fn list_user_devices(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<DevicePublicKeyRecord>, ServerError> {
        let guard = self.state.read().await;
        let mut devices: Vec<DevicePublicKeyRecord> = guard
            .devices
            .values()
            .filter(|d| d.user_id == *user_id)
            .cloned()
            .collect();
        devices.sort_by(|a, b| {
            a.enrolled_at
                .cmp(&b.enrolled_at)
                .then_with(|| a.device_id.as_str().cmp(b.device_id.as_str()))
        });
        Ok(devices)
    }

    async fn list_user_devices_paginated(
        &self,
        user_id: &UserId,
        active_only: bool,
        limit: u32,
        offset: u64,
    ) -> Result<DeviceListPage, ServerError> {
        if i64::try_from(offset).is_err() {
            return Err(ServerError::BadRequest {
                code: "INVALID_PAGINATION",
                message: "offset out of range".to_owned(),
            });
        }
        let effective_limit = usize::try_from(limit.clamp(1, MAX_DEVICE_LIST_LIMIT)).unwrap_or(1);
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);

        let guard = self.state.read().await;
        let mut devices: Vec<DevicePublicKeyRecord> = guard
            .devices
            .values()
            .filter(|d| {
                d.user_id == *user_id && (!active_only || d.status == DeviceKeyStatus::Active)
            })
            .cloned()
            .collect();
        devices.sort_by(|a, b| {
            a.enrolled_at
                .cmp(&b.enrolled_at)
                .then_with(|| a.device_id.as_str().cmp(b.device_id.as_str()))
        });

        let mut page: Vec<DevicePublicKeyRecord> = devices
            .into_iter()
            .skip(skip)
            .take(effective_limit.saturating_add(1))
            .collect();
        let has_more = page.len() > effective_limit;
        if has_more {
            page.truncate(effective_limit);
        }
        let next_offset = has_more.then(|| offset.saturating_add(page.len() as u64));
        Ok(DeviceListPage {
            devices: page,
            has_more,
            next_offset,
        })
    }

    async fn summarize_user_active_dpop_devices(
        &self,
        user_id: &UserId,
    ) -> Result<AccountDpopDeviceSummary, ServerError> {
        let guard = self.state.read().await;
        let mut summary = AccountDpopDeviceSummary::default();
        for device in guard.devices.values() {
            if device.user_id == *user_id && device.status == DeviceKeyStatus::Active {
                summary.active_devices += 1;
                if device.public_key_ed25519.is_some() {
                    summary.active_ed25519_devices += 1;
                }
            }
        }
        Ok(summary)
    }

    async fn update_device_trust_posture(
        &self,
        device_id: &DeviceId,
        trust_posture: DeviceTrustPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        let mut guard = self.state.write().await;
        let device = guard
            .devices
            .get_mut(device_id.as_str())
            .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;
        if device.status != DeviceKeyStatus::Active {
            return Err(ServerError::Conflict {
                code: "DEVICE_KEY_REVOKED",
                message: "cannot update trust posture of a revoked device".to_owned(),
            });
        }
        device.trust_posture = trust_posture;
        Ok(device.clone())
    }

    async fn update_device_hardware_isolation_posture(
        &self,
        device_id: &DeviceId,
        hardware_isolation_posture: HardwareIsolationPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        let mut guard = self.state.write().await;
        let device = guard
            .devices
            .get_mut(device_id.as_str())
            .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;
        if device.status != DeviceKeyStatus::Active {
            return Err(ServerError::Conflict {
                code: "DEVICE_KEY_REVOKED",
                message: "cannot update hardware isolation posture of a revoked device".to_owned(),
            });
        }
        device.hardware_isolation_posture = hardware_isolation_posture;
        Ok(device.clone())
    }

    async fn revoke_device_key(
        &self,
        device_id: &DeviceId,
        now: DateTime<Utc>,
    ) -> Result<DeviceRevocationResult, ServerError> {
        let mut guard = self.state.write().await;
        let device = guard
            .devices
            .get_mut(device_id.as_str())
            .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;
        let user_id = device.user_id.clone();
        let revoked_at = if device.status == DeviceKeyStatus::Revoked {
            device.revoked_at.unwrap_or(now)
        } else {
            device.status = DeviceKeyStatus::Revoked;
            device.revoked_at = Some(now);
            now
        };

        // Level 5 (strictly while holding Level 4 key_vault write lock): atomically
        // revoke bound sessions and step-up assertions with exact PostgreSQL parity.
        if let Some(id_state) = self.linked_identity_state() {
            let mut id_guard = id_state.write().await;
            let _ = revoke_device_sessions_in_memory(&mut id_guard, Some(&user_id), device_id, now);
        }

        let mut revoked_envelopes = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.recipient_device_id == *device_id && env.status == WrappedEnvelopeStatus::Active
            {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked_envelopes += 1;
            }
        }
        delete_edit_leases_for_device_mem(&mut guard, device_id);

        // ADR-005 §3.4.1: Match ANY manifest envelope (active OR revoked) at current_key_version
        // because the device may have already cached WKEK(v) before prior envelope revocation.
        let affected_ws_strings: BTreeSet<String> = guard
            .envelopes
            .values()
            .filter(|env| {
                env.recipient_device_id == *device_id
                    && is_workspace_manifest_resource_id(env.resource_id.as_str())
                    && guard
                        .resources
                        .get(&(
                            env.workspace_id.as_str().to_owned(),
                            env.resource_id.as_str().to_owned(),
                        ))
                        .is_some_and(|r| r.current_key_version == env.key_version)
            })
            .map(|env| env.workspace_id.as_str().to_owned())
            .collect();

        let mut affected_stale_workspace_ids = Vec::with_capacity(affected_ws_strings.len());
        for ws_str in affected_ws_strings {
            let ws_id = WorkspaceId::new(ws_str)?;
            let _ = mark_workspace_manifest_stale_mem(
                &mut guard,
                &ws_id,
                WKEK_STALE_REASON_DEVICE_REVOKED,
                now,
            );
            affected_stale_workspace_ids.push(ws_id);
        }

        Ok(DeviceRevocationResult {
            device_id: device_id.clone(),
            user_id,
            revoked_at,
            revoked_envelopes,
            affected_stale_workspace_ids,
        })
    }

    async fn create_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        let _ = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;
        validate_classification_tags(&resource.classification_tags)?;
        validate_opaque_resource_wkek_state(&resource)?;
        validate_opaque_resource_commitment_state(&resource)?;
        let mut guard = self.state.write().await;
        let key = (
            resource.workspace_id.as_str().to_owned(),
            resource.resource_id.as_str().to_owned(),
        );
        if guard.resources.contains_key(&key) {
            return Err(ServerError::Conflict {
                code: "RESOURCE_ALREADY_EXISTS",
                message: "opaque resource already exists in this workspace".to_owned(),
            });
        }
        ensure_no_conflicting_manifest_alias_mem(
            &guard,
            &resource.workspace_id,
            &resource.resource_id,
        )?;
        guard.resources.insert(key, resource.clone());
        Ok(resource)
    }

    async fn find_opaque_resource(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<Option<OpaqueResourceRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .resources
            .get(&(
                workspace_id.as_str().to_owned(),
                resource_id.as_str().to_owned(),
            ))
            .cloned())
    }

    async fn update_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        let _ = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;
        validate_classification_tags(&resource.classification_tags)?;
        let mut guard = self.state.write().await;
        let key = (
            resource.workspace_id.as_str().to_owned(),
            resource.resource_id.as_str().to_owned(),
        );
        let existing = guard
            .resources
            .get_mut(&key)
            .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
        if resource.current_key_version < existing.current_key_version {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_ROLLBACK",
                message: format!(
                    "cannot roll back key_version from {} to {}",
                    existing.current_key_version, resource.current_key_version
                ),
            });
        }
        existing.current_blob_id = resource.current_blob_id;
        existing.current_key_version = resource.current_key_version;
        existing.classification_tags = resource.classification_tags;
        existing.updated_at = resource.updated_at;
        Ok(existing.clone())
    }

    async fn store_wrapped_envelope(
        &self,
        envelope: WrappedKeyEnvelopeRecord,
    ) -> Result<WrappedKeyEnvelopeRecord, ServerError> {
        let workspace_id = envelope.workspace_id.clone();
        let resource_id = envelope.resource_id.clone();
        let mut stored = self
            .store_wrapped_envelopes_batch(&workspace_id, &resource_id, vec![envelope], true)
            .await?;
        stored.pop().ok_or_else(|| {
            ServerError::Internal("store_wrapped_envelopes_batch returned empty vec".to_owned())
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        let (result, _) = self
            .rotate_resource_keys_with_commitment(
                workspace_id,
                resource_id,
                new_blob_id,
                new_key_version,
                expected_current_key_version,
                new_envelopes,
                strict_pq,
                None,
                false,
                now,
            )
            .await?;
        Ok(result)
    }

    async fn list_wrapped_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        active_only: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        let guard = self.state.read().await;
        let mut out: Vec<WrappedKeyEnvelopeRecord> = guard
            .envelopes
            .values()
            .filter(|e| {
                e.workspace_id == *workspace_id
                    && e.resource_id == *resource_id
                    && recipient_user_id.is_none_or(|uid| e.recipient_user_id == *uid)
                    && (!active_only || e.status == WrappedEnvelopeStatus::Active)
            })
            .cloned()
            .collect();
        sort_envelopes(&mut out);
        Ok(out)
    }

    async fn list_active_envelopes_for_device_version(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: &UserId,
        recipient_device_id: &DeviceId,
        key_version: u32,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        let _ = u32_to_pg_i32(key_version, "key_version")?;
        let guard = self.state.read().await;
        let mut out: Vec<WrappedKeyEnvelopeRecord> = guard
            .envelopes
            .values()
            .filter(|e| {
                e.workspace_id == *workspace_id
                    && e.resource_id == *resource_id
                    && e.recipient_user_id == *recipient_user_id
                    && e.recipient_device_id == *recipient_device_id
                    && e.key_version == key_version
                    && e.status == WrappedEnvelopeStatus::Active
            })
            .cloned()
            .collect();
        out.sort_by_key(|e| e.envelope_id);
        Ok(out)
    }

    async fn summarize_envelope_epoch_posture(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<EpochWrapPosture, ServerError> {
        let _ = u32_to_pg_i32(key_version, "key_version")?;
        let guard = self.state.read().await;
        let mut posture = EpochWrapPosture::default();
        for env in guard.envelopes.values() {
            if env.workspace_id != *workspace_id
                || env.resource_id != *resource_id
                || env.key_version != key_version
            {
                continue;
            }
            if !env.wrap_algorithm.is_hybrid() {
                posture.has_any_classical = true;
            } else if env.status == WrappedEnvelopeStatus::Active && env.revoked_at.is_none() {
                posture.has_active_pq_hybrid = true;
            }
        }
        Ok(posture)
    }

    async fn list_active_epoch_recipient_user_ids(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<Vec<UserId>, ServerError> {
        let _ = u32_to_pg_i32(key_version, "key_version")?;
        let guard = self.state.read().await;
        let recipients: BTreeSet<String> = guard
            .envelopes
            .values()
            .filter(|e| {
                e.workspace_id == *workspace_id
                    && e.resource_id == *resource_id
                    && e.key_version == key_version
                    && e.status == WrappedEnvelopeStatus::Active
                    && e.revoked_at.is_none()
            })
            .map(|e| e.recipient_user_id.as_str().to_owned())
            .collect();
        recipients
            .into_iter()
            .map(|uid| UserId::new(uid).map_err(ServerError::from))
            .collect()
    }

    async fn list_active_envelope_resources_for_user(
        &self,
        workspace_id: &WorkspaceId,
        recipient_user_id: &UserId,
    ) -> Result<Vec<ResourceId>, ServerError> {
        let guard = self.state.read().await;
        let resources: BTreeSet<String> = guard
            .envelopes
            .values()
            .filter(|e| {
                e.workspace_id == *workspace_id
                    && e.recipient_user_id == *recipient_user_id
                    && e.status == WrappedEnvelopeStatus::Active
                    && e.revoked_at.is_none()
            })
            .map(|e| e.resource_id.as_str().to_owned())
            .collect();
        resources
            .into_iter()
            .map(|rid| ResourceId::new(rid).map_err(ServerError::from))
            .collect()
    }

    async fn create_resource_with_envelopes(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<(OpaqueResourceRecord, Vec<WrappedKeyEnvelopeRecord>), ServerError> {
        let (res, envs, _) = self
            .create_resource_with_envelopes_and_commitment(resource, envelopes, None, false)
            .await?;
        Ok((res, envs))
    }

    async fn store_wrapped_envelopes_batch(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        enforce_stale_wkek: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        if envelopes.is_empty() {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: "at least one wrapped key envelope is required".to_owned(),
            });
        }

        let mut seen_devices = HashSet::with_capacity(envelopes.len());
        let mut seen_ids = HashSet::with_capacity(envelopes.len());
        for env in &envelopes {
            if env.workspace_id != *workspace_id || env.resource_id != *resource_id {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WRAPPED_ENVELOPE",
                    message: "envelope workspace_id and resource_id must match target resource"
                        .to_owned(),
                });
            }
            if !seen_devices.insert(env.recipient_device_id.as_str().to_owned()) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_VERSION_CONFLICT",
                    message: "duplicate recipient_device_id in share batch".to_owned(),
                });
            }
            if !seen_ids.insert(env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_wrapped_envelope(env)?;
        }
        let mut envelopes = envelopes;
        envelopes.sort_by(|a, b| {
            a.recipient_device_id
                .as_str()
                .cmp(b.recipient_device_id.as_str())
        });

        let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
        // Strict total lock order: Policy (L1) -> KeyVault (L2/L3/L4/L5) -> Identity (L3b/L5).
        let policy_state = if is_manifest {
            self.linked_policy_state()
        } else {
            None
        };
        let policy_guard = match policy_state.as_ref() {
            Some(ps) => Some(ps.read().await),
            None => None,
        };
        let mut guard = self.state.write().await;
        let res_key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        let (current_version, epoch_status, stale_reason) = {
            let res = guard
                .resources
                .get(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            (
                res.current_key_version,
                res.wkek_epoch_status,
                res.wkek_stale_reason.clone(),
            )
        };
        ensure_not_team_pool_version_mem(&guard, workspace_id, resource_id, current_version)?;

        for env in &envelopes {
            if env.key_version < current_version {
                return Err(ServerError::Conflict {
                    code: "KEY_VERSION_ROLLBACK",
                    message: format!(
                        "envelope key_version {} is older than current resource key_version {current_version}",
                        env.key_version
                    ),
                });
            }
            if env.key_version > current_version {
                return Err(ServerError::Conflict {
                    code: "KEY_VERSION_MISMATCH",
                    message: format!(
                        "envelope key_version {} does not match current resource key_version {current_version}; use rotate_resource_keys to advance versions",
                        env.key_version
                    ),
                });
            }
        }

        if is_manifest {
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal(
                    "manifest store_wrapped_envelopes_batch requires linked InMemoryPolicyStore for atomic membership validation"
                        .to_owned(),
                )
            })?;
            let id_state = self.linked_identity_state().ok_or_else(|| {
                ServerError::Internal(
                    "manifest store_wrapped_envelopes_batch requires linked InMemoryIdentityStore for atomic account status validation"
                        .to_owned(),
                )
            })?;
            let id_guard = id_state.read().await;
            let active_role_members: HashSet<&str> = policy
                .roles
                .values()
                .filter(|r| {
                    r.workspace_id == *workspace_id
                        && r.resource_id.is_none()
                        && r.revoked_at.is_none()
                })
                .map(|r| r.user_id.as_str())
                .collect();
            for env in &envelopes {
                let account = id_guard
                    .accounts_by_id
                    .get(env.recipient_user_id.as_str())
                    .ok_or_else(|| {
                        ServerError::NotFound("recipient user account not found".to_owned())
                    })?;
                if account.status != AccountStatus::Active {
                    return Err(ServerError::Conflict {
                        code: "RECIPIENT_ACCOUNT_INACTIVE",
                        message:
                            "cannot publish wrapped key envelope for an inactive recipient account"
                                .to_owned(),
                    });
                }
                if !active_role_members.contains(env.recipient_user_id.as_str()) {
                    return Err(ServerError::Conflict {
                        code: "RECIPIENT_NOT_IN_WORKSPACE",
                        message: format!(
                            "recipient user `{}` does not hold an active workspace-level role in workspace `{}`",
                            env.recipient_user_id, workspace_id
                        ),
                    });
                }
            }
            if enforce_stale_wkek {
                ensure_wkek_epoch_not_stale(workspace_id, epoch_status, stale_reason.as_deref())?;
            }
            // ADR-005 §3.2.3: When WkekEpochCommitment[current_version] commits
            // `wrap_posture == strict_pq_hybrid`, reject any classical wrap on `/share`
            // even when global `VEIL_REQUIRE_PQ_HYBRID_KEM=false`.
            if let Some(commitment) = guard
                .wkek_epoch_commitments
                .get(&(workspace_id.as_str().to_owned(), current_version))
                && commitment.wrap_posture == WkekWrapPosture::StrictPqHybrid
                && envelopes.iter().any(|env| !env.wrap_algorithm.is_hybrid())
            {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: format!(
                        "workspace `{workspace_id}` WKEK epoch {current_version} commits wrap_posture = `strict_pq_hybrid`; classical wrapping is forbidden"
                    ),
                });
            }
        }

        // Phase 1 (Level 4 parity): validate devices, ownership, algorithms, and slots.
        for env in &envelopes {
            validate_envelope_for_state(&guard, env, current_version)?;
        }
        // Phase 2 (Level 5 parity): check envelope_id uniqueness before inserting.
        for env in &envelopes {
            if guard.envelopes.contains_key(&env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
        }

        for env in &envelopes {
            guard.envelopes.insert(env.envelope_id, env.clone());
        }
        Ok(envelopes)
    }

    async fn revoke_resource_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        recipient_device_id: Option<&DeviceId>,
        key_version: Option<u32>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        if key_version == Some(0) {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "key_version must be >= 1".to_owned(),
            });
        }
        let mut guard = self.state.write().await;
        let res_key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        if !guard.resources.contains_key(&res_key) {
            return Err(ServerError::NotFound(
                "opaque resource not found".to_owned(),
            ));
        }
        let mut revoked = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.workspace_id == *workspace_id
                && env.resource_id == *resource_id
                && env.status == WrappedEnvelopeStatus::Active
                && recipient_user_id.is_none_or(|uid| env.recipient_user_id == *uid)
                && recipient_device_id.is_none_or(|did| env.recipient_device_id == *did)
                && key_version.is_none_or(|ver| env.key_version == ver)
            {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked += 1;
            }
        }
        if recipient_user_id.is_none() && recipient_device_id.is_none() {
            for wwd in guard.workspace_wrapped_deks.values_mut() {
                if wwd.workspace_id == *workspace_id
                    && wwd.resource_id == *resource_id
                    && wwd.status == WrappedEnvelopeStatus::Active
                    && key_version.is_none_or(|ver| wwd.key_version == ver)
                {
                    wwd.status = WrappedEnvelopeStatus::Revoked;
                    wwd.revoked_at = Some(now);
                    revoked += 1;
                }
            }
        }
        if is_workspace_manifest_resource_id(resource_id.as_str()) && revoked >= 1 {
            let _ = mark_workspace_manifest_stale_mem(
                &mut guard,
                workspace_id,
                WKEK_STALE_REASON_ENVELOPE_REVOKED,
                now,
            );
        }
        Ok(revoked)
    }

    async fn revoke_user_envelopes_in_scope(
        &self,
        user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        let mut guard = self.state.write().await;
        let mut revoked = 0u64;
        for env in guard.envelopes.values_mut() {
            let scope_matches = env.workspace_id == *workspace_id
                && resource_id.is_none_or(|res| env.resource_id == *res);
            if env.recipient_user_id == *user_id
                && scope_matches
                && env.status == WrappedEnvelopeStatus::Active
            {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    async fn revoke_all_user_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<UserKeyRevocationResult, ServerError> {
        let mut guard = self.state.write().await;
        let mut revoked_devices = 0u64;
        for dev in guard.devices.values_mut() {
            if dev.user_id == *user_id && dev.status != DeviceKeyStatus::Revoked {
                dev.status = DeviceKeyStatus::Revoked;
                dev.revoked_at = Some(now);
                revoked_devices += 1;
            }
        }
        // Level 5 (strictly while holding Level 4 key_vault write lock): atomically
        // revoke all user sessions and step-up assertions with exact PostgreSQL parity.
        if let Some(id_state) = self.linked_identity_state() {
            let mut id_guard = id_state.write().await;
            revoke_all_user_sessions_in_memory(&mut id_guard, user_id, now);
        }
        let mut revoked_envelopes = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.recipient_user_id == *user_id && env.status == WrappedEnvelopeStatus::Active {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked_envelopes += 1;
            }
        }
        delete_edit_leases_for_user_mem(&mut guard, user_id);

        // ADR-005 §3.4.1: Match ANY manifest envelope (active OR revoked) at current_key_version.
        let affected_ws_strings: BTreeSet<String> = guard
            .envelopes
            .values()
            .filter(|env| {
                env.recipient_user_id == *user_id
                    && is_workspace_manifest_resource_id(env.resource_id.as_str())
                    && guard
                        .resources
                        .get(&(
                            env.workspace_id.as_str().to_owned(),
                            env.resource_id.as_str().to_owned(),
                        ))
                        .is_some_and(|r| r.current_key_version == env.key_version)
            })
            .map(|env| env.workspace_id.as_str().to_owned())
            .collect();

        let mut affected_stale_workspace_ids = Vec::with_capacity(affected_ws_strings.len());
        for ws_str in affected_ws_strings {
            let ws_id = WorkspaceId::new(ws_str)?;
            let _ = mark_workspace_manifest_stale_mem(
                &mut guard,
                &ws_id,
                WKEK_STALE_REASON_ACCOUNT_REVOKED,
                now,
            );
            affected_stale_workspace_ids.push(ws_id);
        }

        Ok(UserKeyRevocationResult {
            revoked_devices,
            revoked_envelopes,
            affected_stale_workspace_ids,
        })
    }

    async fn revoke_account_and_all_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<AccountRevocationResult, ServerError> {
        // Strict total lock order: KeyVault (L2/L4/L5) -> Identity (L3b/L5),
        // matching `revoke_all_user_keys` and `revoke_device_key`.
        let mut guard = self.state.write().await;
        let id_state = self.linked_identity_state().ok_or_else(|| {
            ServerError::Internal(
                "revoke_account_and_all_keys requires linked InMemoryIdentityStore".to_owned(),
            )
        })?;
        let mut id_guard = id_state.write().await;
        let account = id_guard
            .accounts_by_id
            .get_mut(user_id.as_str())
            .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
        account.status = AccountStatus::Revoked;
        account.updated_at = now;
        account.status_changed_at = Some(now);
        let revoked_sessions = revoke_all_user_sessions_in_memory(&mut id_guard, user_id, now);
        drop(id_guard);

        let mut revoked_devices = 0u64;
        for dev in guard.devices.values_mut() {
            if dev.user_id == *user_id && dev.status != DeviceKeyStatus::Revoked {
                dev.status = DeviceKeyStatus::Revoked;
                dev.revoked_at = Some(now);
                revoked_devices += 1;
            }
        }
        let mut revoked_envelopes = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.recipient_user_id == *user_id && env.status == WrappedEnvelopeStatus::Active {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked_envelopes += 1;
            }
        }
        delete_edit_leases_for_user_mem(&mut guard, user_id);

        let affected_ws_strings: BTreeSet<String> = guard
            .envelopes
            .values()
            .filter(|env| {
                env.recipient_user_id == *user_id
                    && is_workspace_manifest_resource_id(env.resource_id.as_str())
                    && guard
                        .resources
                        .get(&(
                            env.workspace_id.as_str().to_owned(),
                            env.resource_id.as_str().to_owned(),
                        ))
                        .is_some_and(|r| r.current_key_version == env.key_version)
            })
            .map(|env| env.workspace_id.as_str().to_owned())
            .collect();

        let mut affected_stale_workspace_ids = Vec::with_capacity(affected_ws_strings.len());
        for ws_str in affected_ws_strings {
            let ws_id = WorkspaceId::new(ws_str)?;
            let _ = mark_workspace_manifest_stale_mem(
                &mut guard,
                &ws_id,
                WKEK_STALE_REASON_ACCOUNT_REVOKED,
                now,
            );
            affected_stale_workspace_ids.push(ws_id);
        }

        Ok(AccountRevocationResult {
            revoked_sessions,
            revoked_devices,
            revoked_envelopes,
            affected_stale_workspace_ids,
        })
    }

    async fn find_workspace_current_wk_version(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<u32>, ServerError> {
        let guard = self.state.read().await;
        Ok(memory_workspace_current_wk_version(&guard, workspace_id))
    }

    async fn find_workspace_wkek_epoch_state(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<WorkspaceWkekEpochState>, ServerError> {
        let guard = self.state.read().await;
        Ok(memory_workspace_wkek_epoch_state(&guard, workspace_id))
    }

    async fn create_resource_with_workspace_wrapped_dek(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        self.create_resource_with_workspace_wrapped_dek_and_commitment(
            resource,
            wrapped_dek,
            require_pq_hybrid_wkek,
            enforce_stale_wkek,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        self.rotate_resource_workspace_wrapped_dek_and_commitment(
            workspace_id,
            resource_id,
            new_blob_id,
            new_key_version,
            expected_current_key_version,
            require_existing_team_pool,
            require_pq_hybrid_wkek,
            enforce_stale_wkek,
            new_wrapped_dek,
            None,
            false,
            now,
        )
        .await
    }

    async fn find_active_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: Option<u32>,
    ) -> Result<Option<WorkspaceWrappedDekRecord>, ServerError> {
        let guard = self.state.read().await;
        let mut matches: Vec<WorkspaceWrappedDekRecord> = guard
            .workspace_wrapped_deks
            .values()
            .filter(|rec| {
                rec.workspace_id == *workspace_id
                    && rec.resource_id == *resource_id
                    && rec.status == WrappedEnvelopeStatus::Active
                    && key_version.is_none_or(|ver| rec.key_version == ver)
            })
            .cloned()
            .collect();
        sort_workspace_wrapped_deks(&mut matches);
        Ok(matches.into_iter().next())
    }

    async fn list_workspace_wrapped_deks(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        active_only: bool,
    ) -> Result<Vec<WorkspaceWrappedDekRecord>, ServerError> {
        let guard = self.state.read().await;
        let mut out: Vec<WorkspaceWrappedDekRecord> = guard
            .workspace_wrapped_deks
            .values()
            .filter(|rec| {
                rec.workspace_id == *workspace_id
                    && rec.resource_id == *resource_id
                    && (!active_only || rec.status == WrappedEnvelopeStatus::Active)
            })
            .cloned()
            .collect();
        sort_workspace_wrapped_deks(&mut out);
        Ok(out)
    }

    async fn find_account_root_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<AccountRootIdentityRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard.account_root_identities.get(user_id.as_str()).cloned())
    }

    async fn register_account_root_identity(
        &self,
        req: RegisterAccountRootRequest,
    ) -> Result<RegisterAccountRootResult, ServerError> {
        // Strict InMemory Lock DAG: KeyVault (L3b/L4) -> Identity (L3b).
        let mut guard = self.state.write().await;
        if let Some(id_state) = self.linked_identity_state() {
            let id_guard = id_state.read().await;
            let acct = id_guard
                .accounts_by_id
                .get(req.user_id.as_str())
                .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
            if acct.status != AccountStatus::Active {
                return Err(ServerError::AccountInactive {
                    status: acct.status,
                });
            }
        }

        if guard
            .account_root_identities
            .contains_key(req.user_id.as_str())
        {
            return Err(ServerError::Conflict {
                code: "ROOT_IDENTITY_ALREADY_EXISTS",
                message: "account already has a registered root signing identity".to_owned(),
            });
        }

        let computed_hash = verify_device_roster_transition(None, &req.genesis_statement)
            .map_err(map_roster_crypto_err)?;
        if !ct_eq_32(&computed_hash, &req.statement_hash) {
            return Err(ServerError::Internal(
                "genesis device roster hash mismatch".to_owned(),
            ));
        }

        let db_devices: Vec<DevicePublicKeyRecord> = guard
            .devices
            .values()
            .filter(|d| d.user_id == req.user_id)
            .cloned()
            .collect();
        reconcile_genesis_roster_with_devices(&req.user_id, &req.genesis_statement, &db_devices)?;

        let issued_at =
            DateTime::from_timestamp(req.genesis_statement.issued_at, 0).ok_or_else(|| {
                ServerError::BadRequest {
                    code: "DEVICE_ROSTER_INVALID",
                    message: "issued_at timestamp out of range".to_owned(),
                }
            })?;

        let root_identity = AccountRootIdentityRecord {
            user_id: req.user_id.clone(),
            root_generation: 1,
            root_signing_pk_ed25519: req.root_signing_pk_ed25519,
            signature_algorithm: req.signature_algorithm,
            pq_signing_pk: req.pq_signing_pk,
            current_roster_seq: 1,
            current_roster_hash: Some(req.statement_hash),
            created_at: req.now,
            updated_at: req.now,
        };
        let genesis_record = DeviceRosterStatementRecord {
            user_id: req.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: req.genesis_statement.prev_hash,
            statement_hash: req.statement_hash,
            canonical_payload: req.canonical_payload,
            signature_algorithm: req.genesis_statement.signature_algorithm,
            signature: *req.genesis_statement.signature.as_bytes(),
            pq_signature: req.genesis_statement.pq_signature.clone(),
            issued_at,
            recorded_at: req.now,
        };

        guard
            .account_root_identities
            .insert(req.user_id.as_str().to_owned(), root_identity.clone());
        guard.device_roster_statements.insert(
            (req.user_id.as_str().to_owned(), 1),
            vec![genesis_record.clone()],
        );

        Ok(RegisterAccountRootResult {
            root_identity,
            genesis_statement: genesis_record,
        })
    }

    async fn append_device_roster_statement(
        &self,
        req: AppendDeviceRosterRequest,
    ) -> Result<AppendDeviceRosterResult, ServerError> {
        // Strict InMemory Lock DAG: KeyVault (L2/L4/L5) -> Identity (L3b/L5).
        let mut guard = self.state.write().await;

        let root = guard
            .account_root_identities
            .get(req.user_id.as_str())
            .cloned()
            .ok_or_else(|| ServerError::NotFoundCoded {
                code: "ROOT_IDENTITY_NOT_FOUND",
                message: "account has no registered root signing identity".to_owned(),
            })?;

        if req.statement.root_generation != root.root_generation {
            return Err(ServerError::Conflict {
                code: "ROSTER_SEQUENCE_CONFLICT",
                message: format!(
                    "expected root_generation {}, got {}",
                    root.root_generation, req.statement.root_generation
                ),
            });
        }
        if !ct_eq_slice(&req.statement.root_pk, &root.root_signing_pk_ed25519) {
            return Err(ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: "statement root_pk does not match account root identity".to_owned(),
            });
        }

        let prev_stmt = if root.current_roster_seq >= 1 {
            let prev_rec = guard
                .device_roster_statements
                .get(&(req.user_id.as_str().to_owned(), root.root_generation))
                .and_then(|list| list.last())
                .ok_or_else(|| {
                    ServerError::Internal("missing previous device roster statement".to_owned())
                })?;
            Some(prev_rec.to_statement()?)
        } else {
            None
        };

        let computed_hash = verify_device_roster_transition(prev_stmt.as_ref(), &req.statement)
            .map_err(map_roster_crypto_err)?;
        if !ct_eq_32(&computed_hash, &req.statement_hash) {
            return Err(ServerError::Internal(
                "device roster statement hash mismatch".to_owned(),
            ));
        }

        let db_devices: Vec<DevicePublicKeyRecord> = guard
            .devices
            .values()
            .filter(|d| d.user_id == req.user_id)
            .cloned()
            .collect();

        let reconciliation = reconcile_roster_transition_with_devices(
            &req.user_id,
            &req.caller_device_id,
            &req.statement,
            &db_devices,
            req.pending_recovery.as_ref(),
        )?;

        let issued_at = DateTime::from_timestamp(req.statement.issued_at, 0).ok_or_else(|| {
            ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: "issued_at timestamp out of range".to_owned(),
            }
        })?;

        // Validate recovery session binding precondition BEFORE mutating any state!
        let id_state = self.linked_identity_state();
        let mut id_guard = match id_state.as_ref() {
            Some(st) => Some(st.write().await),
            None => None,
        };
        if let Some(id_g) = id_guard.as_ref() {
            let acct = id_g
                .accounts_by_id
                .get(req.user_id.as_str())
                .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
            if acct.status != AccountStatus::Active {
                return Err(ServerError::AccountInactive {
                    status: acct.status,
                });
            }
            if reconciliation.is_recovery_activation
                && let Some(ctx) = req.pending_recovery.as_ref()
            {
                let sess = id_g
                    .sessions_by_id
                    .get(&ctx.session_id)
                    .ok_or(ServerError::SessionInvalid)?;
                if sess.user_id != req.user_id || sess.revoked_at.is_some() {
                    return Err(ServerError::SessionRevoked);
                }
                if sess.device_id.is_some() {
                    return Err(ServerError::DpopSessionDeviceMismatch);
                }
            }
        }

        // Apply device activations (`PendingApproval -> Active`).
        for dev_id in &reconciliation.newly_activated_device_ids {
            if let Some(dev) = guard.devices.get_mut(dev_id.as_str()) {
                dev.status = DeviceKeyStatus::Active;
            }
        }

        // Apply device revocations (`Active | PendingApproval -> Revoked`).
        let revoked_dev_set: HashSet<&str> = reconciliation
            .newly_revoked_device_ids
            .iter()
            .map(DeviceId::as_str)
            .collect();
        for dev_id in &reconciliation.newly_revoked_device_ids {
            if let Some(dev) = guard.devices.get_mut(dev_id.as_str()) {
                dev.status = DeviceKeyStatus::Revoked;
                dev.revoked_at = Some(req.now);
            }
        }

        // Level 5: cascade-revoke sessions for newly revoked devices + bind recovery session on commit.
        let mut revoked_sessions = 0u64;
        let mut session_bound_device_id = None;
        if let Some(id_g) = id_guard.as_mut() {
            for dev_id in &reconciliation.newly_revoked_device_ids {
                revoked_sessions = revoked_sessions.saturating_add(
                    revoke_device_sessions_in_memory(id_g, Some(&req.user_id), dev_id, req.now),
                );
            }
            if reconciliation.is_recovery_activation
                && let Some(ctx) = req.pending_recovery.as_ref()
                && let Some(sess) = id_g.sessions_by_id.get_mut(&ctx.session_id)
            {
                sess.device_id = Some(ctx.caller_device_id.clone());
                session_bound_device_id = Some(ctx.caller_device_id.clone());
            }
        }
        drop(id_guard);

        let mut revoked_envelopes = 0u64;
        let mut affected_ws_strings: BTreeSet<String> = BTreeSet::new();
        if !revoked_dev_set.is_empty() {
            for env in guard.envelopes.values_mut() {
                if revoked_dev_set.contains(env.recipient_device_id.as_str())
                    && env.status == WrappedEnvelopeStatus::Active
                {
                    env.status = WrappedEnvelopeStatus::Revoked;
                    env.revoked_at = Some(req.now);
                    revoked_envelopes += 1;
                }
            }
            guard
                .edit_leases
                .retain(|_, lease| !revoked_dev_set.contains(lease.holder_device_id.as_str()));
            for env in guard.envelopes.values() {
                if revoked_dev_set.contains(env.recipient_device_id.as_str())
                    && is_workspace_manifest_resource_id(env.resource_id.as_str())
                    && guard
                        .resources
                        .get(&(
                            env.workspace_id.as_str().to_owned(),
                            env.resource_id.as_str().to_owned(),
                        ))
                        .is_some_and(|r| r.current_key_version == env.key_version)
                {
                    affected_ws_strings.insert(env.workspace_id.as_str().to_owned());
                }
            }
        }

        let mut affected_stale_workspace_ids = Vec::with_capacity(affected_ws_strings.len());
        for ws_str in affected_ws_strings {
            let ws_id = WorkspaceId::new(ws_str)?;
            let _ = mark_workspace_manifest_stale_mem(
                &mut guard,
                &ws_id,
                WKEK_STALE_REASON_DEVICE_REVOKED,
                req.now,
            );
            affected_stale_workspace_ids.push(ws_id);
        }

        let record = DeviceRosterStatementRecord {
            user_id: req.user_id.clone(),
            root_generation: req.statement.root_generation,
            roster_seq: req.statement.roster_seq,
            prev_hash: req.statement.prev_hash,
            statement_hash: req.statement_hash,
            canonical_payload: req.canonical_payload,
            signature_algorithm: req.statement.signature_algorithm,
            signature: *req.statement.signature.as_bytes(),
            pq_signature: req.statement.pq_signature.clone(),
            issued_at,
            recorded_at: req.now,
        };
        guard
            .device_roster_statements
            .entry((
                req.user_id.as_str().to_owned(),
                req.statement.root_generation,
            ))
            .or_default()
            .push(record.clone());

        let updated_root = AccountRootIdentityRecord {
            current_roster_seq: req.statement.roster_seq,
            current_roster_hash: Some(req.statement_hash),
            updated_at: req.now,
            ..root
        };
        guard
            .account_root_identities
            .insert(req.user_id.as_str().to_owned(), updated_root.clone());

        Ok(AppendDeviceRosterResult {
            root_identity: updated_root,
            statement: record,
            activated_device_ids: reconciliation.newly_activated_device_ids,
            revoked_device_ids: reconciliation.newly_revoked_device_ids,
            revoked_sessions,
            revoked_envelopes,
            affected_stale_workspace_ids,
            session_bound_device_id,
        })
    }

    async fn reset_account_root_identity(
        &self,
        req: ResetAccountRootRequest,
    ) -> Result<ResetAccountRootResult, ServerError> {
        // Strict InMemory Lock DAG: KeyVault (L2/L4/L5) -> Identity (L3b/L5).
        let mut guard = self.state.write().await;
        let id_state = self.linked_identity_state().ok_or_else(|| {
            ServerError::Internal(
                "reset_account_root_identity requires linked InMemoryIdentityStore".to_owned(),
            )
        })?;
        let mut id_guard = id_state.write().await;

        if !id_guard.accounts_by_id.contains_key(req.user_id.as_str()) {
            return Err(ServerError::NotFound("account not found".to_owned()));
        }
        let existing_root = guard
            .account_root_identities
            .get(req.user_id.as_str())
            .cloned()
            .ok_or_else(|| ServerError::NotFoundCoded {
                code: "ROOT_IDENTITY_NOT_FOUND",
                message: "target account does not have a registered root signing identity"
                    .to_owned(),
            })?;
        let next_generation = existing_root
            .root_generation
            .checked_add(1)
            .ok_or_else(|| ServerError::Conflict {
                code: "ROSTER_SEQUENCE_CONFLICT",
                message: "root_generation overflow".to_owned(),
            })?;

        let revoked_sessions =
            revoke_all_user_sessions_in_memory(&mut id_guard, &req.user_id, req.now);
        drop(id_guard);

        let mut revoked_devices = 0u64;
        for dev in guard.devices.values_mut() {
            if dev.user_id == req.user_id && dev.status != DeviceKeyStatus::Revoked {
                dev.status = DeviceKeyStatus::Revoked;
                dev.revoked_at = Some(req.now);
                revoked_devices += 1;
            }
        }
        let mut revoked_envelopes = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.recipient_user_id == req.user_id && env.status == WrappedEnvelopeStatus::Active {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(req.now);
                revoked_envelopes += 1;
            }
        }
        delete_edit_leases_for_user_mem(&mut guard, &req.user_id);

        let affected_ws_strings: BTreeSet<String> = guard
            .envelopes
            .values()
            .filter(|env| {
                env.recipient_user_id == req.user_id
                    && is_workspace_manifest_resource_id(env.resource_id.as_str())
                    && guard
                        .resources
                        .get(&(
                            env.workspace_id.as_str().to_owned(),
                            env.resource_id.as_str().to_owned(),
                        ))
                        .is_some_and(|r| r.current_key_version == env.key_version)
            })
            .map(|env| env.workspace_id.as_str().to_owned())
            .collect();

        let mut affected_stale_workspace_ids = Vec::with_capacity(affected_ws_strings.len());
        for ws_str in affected_ws_strings {
            let ws_id = WorkspaceId::new(ws_str)?;
            let _ = mark_workspace_manifest_stale_mem(
                &mut guard,
                &ws_id,
                WKEK_STALE_REASON_ACCOUNT_REVOKED,
                req.now,
            );
            affected_stale_workspace_ids.push(ws_id);
        }

        let updated_root = AccountRootIdentityRecord {
            user_id: req.user_id.clone(),
            root_generation: next_generation,
            root_signing_pk_ed25519: req.new_root_signing_pk_ed25519,
            signature_algorithm: req.signature_algorithm,
            pq_signing_pk: req.new_pq_signing_pk,
            current_roster_seq: 0,
            current_roster_hash: None,
            created_at: existing_root.created_at,
            updated_at: req.now,
        };
        guard
            .account_root_identities
            .insert(req.user_id.as_str().to_owned(), updated_root.clone());

        Ok(ResetAccountRootResult {
            root_identity: updated_root,
            revoked_devices,
            revoked_sessions,
            revoked_envelopes,
            affected_stale_workspace_ids,
        })
    }

    async fn list_device_roster_statements(
        &self,
        user_id: &UserId,
        root_generation: Option<u64>,
        since_roster_seq: Option<u64>,
    ) -> Result<Vec<DeviceRosterStatementRecord>, ServerError> {
        if let Some(g) = root_generation {
            let _ = u64_to_pg_i64(g, "root_generation")?;
        }
        let since = since_roster_seq.unwrap_or(0);
        let _ = u64_to_pg_i64(since, "since_roster_seq")?;
        let guard = self.state.read().await;
        let mut out = Vec::new();
        for ((uid, root_gen), stmts) in &guard.device_roster_statements {
            if uid != user_id.as_str() {
                continue;
            }
            if root_generation.is_some_and(|expected| *root_gen != expected) {
                continue;
            }
            for stmt in stmts {
                if stmt.roster_seq > since {
                    out.push(stmt.clone());
                }
            }
        }
        out.sort_by_key(|s| (s.root_generation, s.roster_seq));
        Ok(out)
    }

    async fn find_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        wk_version: Option<u32>,
    ) -> Result<Option<WkekEpochCommitmentRecord>, ServerError> {
        let guard = self.state.read().await;
        let target_ver = match wk_version {
            Some(v) => v,
            None => match find_workspace_manifest_mem(&guard, workspace_id) {
                Some(m) => m.current_key_version,
                None => return Ok(None),
            },
        };
        let _ = u32_to_pg_i32(target_ver, "wk_version")?;
        Ok(guard
            .wkek_epoch_commitments
            .get(&(workspace_id.as_str().to_owned(), target_ver))
            .cloned())
    }

    async fn store_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        submission: WkekCommitmentSubmission,
    ) -> Result<WkekEpochCommitmentRecord, ServerError> {
        // Strict InMemory Lock DAG: Policy (L1) -> KeyVault (L2/L4/L5) -> Identity (L3b).
        let policy_state = self.linked_policy_state().ok_or_else(|| {
            ServerError::Internal(
                "store_wkek_epoch_commitment requires linked InMemoryPolicyStore".to_owned(),
            )
        })?;
        let id_state = self.linked_identity_state().ok_or_else(|| {
            ServerError::Internal(
                "store_wkek_epoch_commitment requires linked InMemoryIdentityStore".to_owned(),
            )
        })?;
        let policy_guard = policy_state.read().await;
        let mut guard = self.state.write().await;
        let id_guard = id_state.read().await;

        let caller_acct = id_guard
            .accounts_by_id
            .get(submission.caller_user_id.as_str())
            .ok_or_else(|| ServerError::NotFound("caller account not found".to_owned()))?;
        if caller_acct.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: caller_acct.status,
            });
        }

        let manifest = find_workspace_manifest_mem(&guard, workspace_id)
            .ok_or_else(|| ServerError::NotFound("workspace manifest not found".to_owned()))?
            .clone();
        ensure_wkek_epoch_not_stale(
            workspace_id,
            manifest.wkek_epoch_status,
            manifest.wkek_stale_reason.as_deref(),
        )?;

        if submission.commitment.wrap_posture.is_strict_pq_hybrid() {
            let has_classical_envelope = guard.envelopes.values().any(|e| {
                e.workspace_id == *workspace_id
                    && e.resource_id == manifest.resource_id
                    && e.key_version == manifest.current_key_version
                    && !e.wrap_algorithm.is_hybrid()
            });
            if has_classical_envelope {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: "cannot publish strict_pq_hybrid WKEK commitment for an epoch containing classical x25519 envelopes (active or revoked); rotate WKEK with hybrid envelopes first"
                        .to_owned(),
                });
            }
        }

        let active_envelopes: Vec<WrappedKeyEnvelopeRecord> = guard
            .envelopes
            .values()
            .filter(|e| {
                e.workspace_id == *workspace_id
                    && e.resource_id == manifest.resource_id
                    && e.key_version == manifest.current_key_version
                    && e.status == WrappedEnvelopeStatus::Active
            })
            .cloned()
            .collect();

        let active_member_set: HashSet<&str> = policy_guard
            .roles
            .values()
            .filter(|r| {
                r.workspace_id == *workspace_id
                    && r.resource_id.is_none()
                    && r.revoked_at.is_none()
                    && id_guard
                        .accounts_by_id
                        .get(r.user_id.as_str())
                        .is_some_and(|a| a.status == AccountStatus::Active)
            })
            .map(|r| r.user_id.as_str())
            .collect();
        for env in &active_envelopes {
            if !active_member_set.contains(env.recipient_user_id.as_str()) {
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_CONFLICT",
                    message: format!(
                        "active manifest envelope recipient `{}` is not an active workspace member",
                        env.recipient_user_id
                    ),
                });
            }
            let dev = guard
                .devices
                .get(env.recipient_device_id.as_str())
                .ok_or_else(|| ServerError::Conflict {
                    code: "WKEK_COMMITMENT_CONFLICT",
                    message: format!(
                        "active manifest envelope recipient device `{}` not found",
                        env.recipient_device_id
                    ),
                })?;
            if dev.user_id != env.recipient_user_id || dev.status != DeviceKeyStatus::Active {
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_CONFLICT",
                    message: format!(
                        "active manifest envelope recipient device `{}` is not an active device of `{}`",
                        env.recipient_device_id, env.recipient_user_id
                    ),
                });
            }
        }
        drop(id_guard);

        let record = verify_and_build_wkek_commitment_mem(
            &policy_guard,
            &guard,
            workspace_id,
            manifest.current_key_version,
            &active_envelopes,
            &submission,
        )?;
        guard.wkek_epoch_commitments.insert(
            (workspace_id.as_str().to_owned(), record.wk_version),
            record.clone(),
        );
        Ok(record)
    }

    async fn create_resource_with_envelopes_and_commitment(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        self.create_resource_with_envelopes_and_blob_commitment(
            resource,
            envelopes,
            commitment,
            require_signed_rosters,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn create_resource_with_envelopes_and_blob_commitment(
        &self,
        mut resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        let _ = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;
        if envelopes.is_empty() {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: "at least one wrapped key envelope is required".to_owned(),
            });
        }
        validate_classification_tags(&resource.classification_tags)?;
        validate_opaque_resource_wkek_state(&resource)?;
        validate_opaque_resource_commitment_state(&resource)?;
        if resource.is_blob_committed() || resource.current_revision != 1 {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "initial resource creation must pass uncommitted defaults (current_revision = 1) and supply commitments via blob_commitment".to_owned(),
            });
        }

        let is_manifest = is_workspace_manifest_resource_id(resource.resource_id.as_str());
        if !is_manifest && commitment.is_some() {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: "wkek_commitment is only permitted on workspace manifest resources"
                    .to_owned(),
            });
        }
        if let Some(sub) = blob_commitment.as_ref() {
            if sub.revision != 1 {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "initial resource create blob commitment must have revision = 1"
                        .to_owned(),
                });
            }
            if sub.expected_revision.is_some() {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "expected_revision is not permitted on resource create".to_owned(),
                });
            }
            let _ = blob_commitment_u64_to_pg_i64(sub.authority_seq, "commitment_authority_seq")?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_root_generation,
                "commitment_signer_root_generation",
            )?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_roster_seq,
                "commitment_signer_roster_seq",
            )?;
        }

        let mut seen_devices = HashSet::with_capacity(envelopes.len());
        let mut seen_ids = HashSet::with_capacity(envelopes.len());
        for env in &envelopes {
            if env.workspace_id != resource.workspace_id || env.resource_id != resource.resource_id
            {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WRAPPED_ENVELOPE",
                    message: "envelope workspace_id and resource_id must match target resource"
                        .to_owned(),
                });
            }
            if !seen_devices.insert(env.recipient_device_id.as_str().to_owned()) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_VERSION_CONFLICT",
                    message: "duplicate recipient_device_id in envelope batch".to_owned(),
                });
            }
            if !seen_ids.insert(env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_wrapped_envelope(env)?;
        }
        let mut envelopes = envelopes;
        envelopes.sort_by(|a, b| {
            a.recipient_device_id
                .as_str()
                .cmp(b.recipient_device_id.as_str())
        });

        // Strict total lock order: Policy (L1) -> KeyVault (L2/L3/L4/L5) -> Identity (L3b/L5).
        let policy_state = if is_manifest || blob_commitment.is_some() {
            self.linked_policy_state()
        } else {
            None
        };
        let policy_guard = match policy_state.as_ref() {
            Some(ps) => Some(ps.read().await),
            None => None,
        };
        let mut guard = self.state.write().await;
        let res_key = (
            resource.workspace_id.as_str().to_owned(),
            resource.resource_id.as_str().to_owned(),
        );
        if guard.resources.contains_key(&res_key) {
            return Err(ServerError::Conflict {
                code: "RESOURCE_ALREADY_EXISTS",
                message: "opaque resource already exists in this workspace".to_owned(),
            });
        }
        ensure_no_conflicting_manifest_alias_mem(
            &guard,
            &resource.workspace_id,
            &resource.resource_id,
        )?;

        if is_manifest {
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal(
                    "manifest create_resource_with_envelopes requires linked InMemoryPolicyStore for atomic membership validation"
                        .to_owned(),
                )
            })?;
            let id_state = self.linked_identity_state().ok_or_else(|| {
                ServerError::Internal(
                    "manifest create_resource_with_envelopes requires linked InMemoryIdentityStore for atomic account status validation"
                        .to_owned(),
                )
            })?;
            let id_guard = id_state.read().await;
            let active_role_members: HashSet<&str> = policy
                .roles
                .values()
                .filter(|r| {
                    r.workspace_id == resource.workspace_id
                        && r.resource_id.is_none()
                        && r.revoked_at.is_none()
                })
                .map(|r| r.user_id.as_str())
                .collect();
            for env in &envelopes {
                let account = id_guard
                    .accounts_by_id
                    .get(env.recipient_user_id.as_str())
                    .ok_or_else(|| {
                        ServerError::NotFound("recipient user account not found".to_owned())
                    })?;
                if account.status != AccountStatus::Active {
                    return Err(ServerError::Conflict {
                        code: "RECIPIENT_ACCOUNT_INACTIVE",
                        message:
                            "cannot publish wrapped key envelope for an inactive recipient account"
                                .to_owned(),
                    });
                }
                if !active_role_members.contains(env.recipient_user_id.as_str()) {
                    return Err(ServerError::Conflict {
                        code: "RECIPIENT_NOT_IN_WORKSPACE",
                        message: format!(
                            "recipient user `{}` does not hold an active workspace-level role in workspace `{}`",
                            env.recipient_user_id, resource.workspace_id
                        ),
                    });
                }
            }
            drop(id_guard);
        }

        // Phase 1 (Level 4 parity): validate devices, ownership, algorithms, and slots.
        for env in &envelopes {
            validate_envelope_for_state(&guard, env, resource.current_key_version)?;
        }
        // Phase 2 (Level 5 parity): check envelope_id uniqueness before inserting.
        for env in &envelopes {
            if guard.envelopes.contains_key(&env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
        }

        let persisted_commitment = if is_manifest {
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal("missing policy guard for manifest commitment".to_owned())
            })?;
            if let Some(sub) = commitment.as_ref() {
                Some(verify_and_build_wkek_commitment_mem(
                    policy,
                    &guard,
                    &resource.workspace_id,
                    resource.current_key_version,
                    &envelopes,
                    sub,
                )?)
            } else if require_signed_rosters {
                if policy
                    .authority_statements
                    .get(resource.workspace_id.as_str())
                    .is_none_or(Vec::is_empty)
                {
                    return Err(ServerError::Conflict {
                        code: "SIGNED_AUTHORITY_REQUIRED",
                        message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a genesis WorkspaceAuthorityStatement before creating the workspace manifest".to_owned(),
                    });
                }
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_REQUIRED",
                    message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a signed wkek_commitment on workspace manifest creation".to_owned(),
                });
            } else {
                // H-3: Per-workspace one-way WKEK commitment ratchet even when VEIL_REQUIRE_SIGNED_ROSTERS=false.
                let has_any_commitment = guard
                    .wkek_epoch_commitments
                    .keys()
                    .any(|(ws, _)| ws == resource.workspace_id.as_str());
                let authority_requires_commitment = policy
                    .authority_statements
                    .get(resource.workspace_id.as_str())
                    .and_then(|list| list.first())
                    .is_some_and(|genesis| {
                        resource.current_key_version >= genesis.genesis_wk_version
                    });
                if has_any_commitment || authority_requires_commitment {
                    return Err(ServerError::Conflict {
                        code: "WKEK_COMMITMENT_REQUIRED",
                        message: "workspace already participates in signed authority / WKEK epoch commitments; a signed wkek_commitment is required on manifest creation".to_owned(),
                    });
                }
                None
            }
        } else {
            None
        };

        if let Some(sub) = blob_commitment.as_ref() {
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment create requires linked InMemoryPolicyStore".to_owned(),
                )
            })?;
            let id_state = self.linked_identity_state().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment create requires linked InMemoryIdentityStore".to_owned(),
                )
            })?;
            let id_guard = id_state.read().await;
            verify_blob_commitment_mem(
                policy,
                &guard,
                &id_guard,
                &resource.workspace_id,
                &resource.resource_id,
                resource.current_key_version,
                &resource.current_blob_id,
                [0u8; 32],
                sub,
                is_manifest,
            )?;
            drop(id_guard);
            resource.apply_blob_commitment([0u8; 32], sub);
        } else if require_blob_commitments {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "VEIL_REQUIRE_BLOB_COMMITMENTS=true requires a signed BlobFreshnessCommitment on resource creation".to_owned(),
            });
        }

        guard.resources.insert(res_key, resource.clone());
        for env in &envelopes {
            guard.envelopes.insert(env.envelope_id, env.clone());
        }
        if let Some(rec) = persisted_commitment.as_ref() {
            guard.wkek_epoch_commitments.insert(
                (resource.workspace_id.as_str().to_owned(), rec.wk_version),
                rec.clone(),
            );
        }
        Ok((resource, envelopes, persisted_commitment))
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys_with_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        now: DateTime<Utc>,
    ) -> Result<(KeyRotationResult, Option<WkekEpochCommitmentRecord>), ServerError> {
        self.rotate_resource_keys_with_blob_commitment(
            workspace_id,
            resource_id,
            new_blob_id,
            new_key_version,
            expected_current_key_version,
            new_envelopes,
            strict_pq,
            commitment,
            require_signed_rosters,
            None,
            false,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn rotate_resource_keys_with_blob_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<(KeyRotationResult, Option<WkekEpochCommitmentRecord>), ServerError> {
        let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
        if !is_manifest && commitment.is_some() {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: "wkek_commitment is only permitted on workspace manifest rotations"
                    .to_owned(),
            });
        }

        // Pre-lock batch validation & deterministic sort by `recipient_device_id ASC`
        // matching PostgreSQL F6 lock hierarchy parity.
        let mut seen_devices = HashSet::with_capacity(new_envelopes.len());
        let mut seen_ids = HashSet::with_capacity(new_envelopes.len());
        for env in &new_envelopes {
            if env.workspace_id != *workspace_id
                || env.resource_id != *resource_id
                || env.key_version != new_key_version
            {
                return Err(ServerError::BadRequest {
                    code: "ENVELOPE_ROTATION_MISMATCH",
                    message:
                        "all rotated envelopes must match target workspace, resource, and key_version"
                            .to_owned(),
                });
            }
            if !seen_devices.insert(env.recipient_device_id.as_str().to_owned()) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_VERSION_CONFLICT",
                    message: "duplicate recipient_device_id in key rotation batch".to_owned(),
                });
            }
            if !seen_ids.insert(env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_wrapped_envelope(env)?;
            if !is_manifest && strict_pq && !env.wrap_algorithm.is_hybrid() {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message:
                        "strict Post-Quantum key rotation requires x25519-mlkem768 hybrid wrapped key envelopes"
                            .to_owned(),
                });
            }
        }
        let mut new_envelopes = new_envelopes;
        new_envelopes.sort_by(|a, b| {
            a.recipient_device_id
                .as_str()
                .cmp(b.recipient_device_id.as_str())
        });

        // Strict total lock order: Policy (L1) -> KeyVault (L2/L3/L4/L5) -> Identity (L3b/L5).
        let policy_state = if is_manifest || blob_commitment.is_some() {
            self.linked_policy_state()
        } else {
            None
        };
        let policy_guard = match policy_state.as_ref() {
            Some(ps) => Some(ps.read().await),
            None => None,
        };
        let mut guard = self.state.write().await;

        let res_key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        let (existing_version, old_blob_sha256, old_revision, old_authority_seq) = {
            let res = guard
                .resources
                .get(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            (
                res.current_key_version,
                res.current_blob_sha256,
                res.current_revision,
                res.commitment_authority_seq,
            )
        };

        if let Some(expected_current) = expected_current_key_version
            && expected_current != existing_version
        {
            return Err(ServerError::Conflict {
                code: if is_manifest {
                    "STALE_WORKSPACE_KEY_VERSION"
                } else {
                    "KEY_VERSION_CONFLICT"
                },
                message: format!(
                    "expected current_key_version {expected_current}, but server has {existing_version}"
                ),
            });
        }

        validate_exact_next_key_version(existing_version, new_key_version, is_manifest)?;

        if is_manifest {
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal(
                    "manifest rotate_resource_keys requires linked InMemoryPolicyStore for atomic roster validation"
                        .to_owned(),
                )
            })?;
            let id_state = self.linked_identity_state().ok_or_else(|| {
                ServerError::Internal(
                    "manifest rotate_resource_keys requires linked InMemoryIdentityStore for atomic account status validation"
                        .to_owned(),
                )
            })?;
            let id_guard = id_state.read().await;

            // Active workspace-level members (`resource_id = None` and `accounts.status == Active`).
            let active_member_set: HashSet<&str> = policy
                .roles
                .values()
                .filter(|r| {
                    r.workspace_id == *workspace_id
                        && r.resource_id.is_none()
                        && r.revoked_at.is_none()
                        && id_guard
                            .accounts_by_id
                            .get(r.user_id.as_str())
                            .is_some_and(|a| a.status == AccountStatus::Active)
                })
                .map(|r| r.user_id.as_str())
                .collect();

            // Check #1: Every submitted recipient must be an active workspace-level member.
            for env in &new_envelopes {
                if !active_member_set.contains(env.recipient_user_id.as_str()) {
                    return Err(ServerError::Conflict {
                        code: "RECIPIENT_NOT_IN_WORKSPACE",
                        message: format!(
                            "recipient `{}` does not hold an active workspace-level role in `{workspace_id}`",
                            env.recipient_user_id
                        ),
                    });
                }
            }

            // Collect all eligible active devices across all active workspace members sorted by device_id ASC.
            let mut required_active_devices: Vec<(String, String, DevicePublicKeyAlgorithm)> =
                guard
                    .devices
                    .values()
                    .filter(|d| {
                        d.status == DeviceKeyStatus::Active
                            && active_member_set.contains(d.user_id.as_str())
                    })
                    .map(|d| {
                        (
                            d.user_id.as_str().to_owned(),
                            d.device_id.as_str().to_owned(),
                            d.algorithm,
                        )
                    })
                    .collect();
            required_active_devices.sort_by(|a, b| a.1.cmp(&b.1));

            // Check #2: Strict PQ classical device blocker takes precedence over PQ_HYBRID_KEM_REQUIRED
            // and ROTATION_ROSTER_INCOMPLETE when an active member holds an active x25519 device.
            if strict_pq {
                let blocking_classical: Vec<String> = required_active_devices
                    .iter()
                    .filter(|(_, _, algo)| *algo == DevicePublicKeyAlgorithm::X25519)
                    .map(|(uid, did, _)| format!("{uid}/{did}"))
                    .collect();
                if !blocking_classical.is_empty() {
                    return Err(ServerError::Conflict {
                        code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
                        message: format!(
                            "cannot complete strict Post-Quantum manifest rotation for workspace `{workspace_id}` while active workspace members hold active classical x25519 devices: {}; revoke or upgrade those devices first",
                            blocking_classical.join(", ")
                        ),
                    });
                }
                if new_envelopes
                    .iter()
                    .any(|env| !env.wrap_algorithm.is_hybrid())
                {
                    return Err(ServerError::BadRequest {
                        code: "PQ_HYBRID_KEM_REQUIRED",
                        message:
                            "strict Post-Quantum key rotation requires x25519-mlkem768 hybrid wrapped key envelopes"
                                .to_owned(),
                    });
                }
            }

            // Check #3: Verify every submitted envelope (device exists, owner, active, algorithm).
            for env in &new_envelopes {
                validate_envelope_for_state(&guard, env, new_key_version)?;
            }

            // Check #4: 100% active member device coverage.
            let submitted_devices: HashSet<&str> = new_envelopes
                .iter()
                .map(|env| env.recipient_device_id.as_str())
                .collect();
            let missing_devices: Vec<String> = required_active_devices
                .iter()
                .filter(|(_, did, _)| !submitted_devices.contains(did.as_str()))
                .map(|(uid, did, _)| format!("{uid}/{did}"))
                .collect();
            if !missing_devices.is_empty() {
                return Err(ServerError::Conflict {
                    code: "ROTATION_ROSTER_INCOMPLETE",
                    message: format!(
                        "manifest rotation for workspace `{workspace_id}` must wrap the new WKEK for 100% of active member devices; missing active devices: {}",
                        missing_devices.join(", ")
                    ),
                });
            }

            // Check #5: Empty manifest guard.
            if new_envelopes.is_empty() {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WRAPPED_ENVELOPE",
                    message: "manifest rotation requires at least one wrapped key envelope"
                        .to_owned(),
                });
            }
            drop(id_guard);
        } else {
            for env in &new_envelopes {
                validate_envelope_for_state(&guard, env, new_key_version)?;
            }
        }

        // Phase 2 pre-flight (matching PostgreSQL Phase 2 `pg_insert_envelope_tx` precedence):
        for env in &new_envelopes {
            if guard.envelopes.contains_key(&env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
        }

        let persisted_commitment = if is_manifest {
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal("missing policy guard for manifest commitment".to_owned())
            })?;
            if let Some(sub) = commitment.as_ref() {
                Some(verify_and_build_wkek_commitment_mem(
                    policy,
                    &guard,
                    workspace_id,
                    new_key_version,
                    &new_envelopes,
                    sub,
                )?)
            } else if require_signed_rosters {
                if policy
                    .authority_statements
                    .get(workspace_id.as_str())
                    .is_none_or(Vec::is_empty)
                {
                    return Err(ServerError::Conflict {
                        code: "SIGNED_AUTHORITY_REQUIRED",
                        message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a WorkspaceAuthorityStatement before rotating the workspace manifest".to_owned(),
                    });
                }
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_REQUIRED",
                    message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a signed wkek_commitment on workspace manifest rotation".to_owned(),
                });
            } else {
                // H-3: Per-workspace one-way WKEK commitment ratchet even when VEIL_REQUIRE_SIGNED_ROSTERS=false.
                let has_any_commitment = guard
                    .wkek_epoch_commitments
                    .keys()
                    .any(|(ws, _)| ws == workspace_id.as_str());
                let authority_requires_commitment = policy
                    .authority_statements
                    .get(workspace_id.as_str())
                    .and_then(|list| list.first())
                    .is_some_and(|genesis| new_key_version >= genesis.genesis_wk_version);
                if has_any_commitment || authority_requires_commitment {
                    return Err(ServerError::Conflict {
                        code: "WKEK_COMMITMENT_REQUIRED",
                        message: "workspace already participates in signed authority / WKEK epoch commitments; a signed wkek_commitment is required on manifest rotation".to_owned(),
                    });
                }
                None
            }
        } else {
            None
        };

        let verified_prev_sha = if let Some(sub) = blob_commitment.as_ref() {
            let prev_sha = evaluate_blob_commitment_transition(
                old_blob_sha256,
                old_revision,
                old_authority_seq,
                None,
                sub.expected_revision,
                sub.revision,
                sub.authority_seq,
                false,
            )?;
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment rotation requires linked InMemoryPolicyStore".to_owned(),
                )
            })?;
            let id_state = self.linked_identity_state().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment rotation requires linked InMemoryIdentityStore".to_owned(),
                )
            })?;
            let id_guard = id_state.read().await;
            verify_blob_commitment_mem(
                policy,
                &guard,
                &id_guard,
                workspace_id,
                resource_id,
                new_key_version,
                &new_blob_id,
                prev_sha,
                sub,
                is_manifest,
            )?;
            drop(id_guard);
            Some(prev_sha)
        } else if require_blob_commitments || old_blob_sha256.is_some() {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "a signed BlobFreshnessCommitment is required when rotating this resource"
                    .to_owned(),
            });
        } else {
            None
        };

        let mut revoked_previous_envelopes = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.workspace_id == *workspace_id
                && env.resource_id == *resource_id
                && env.key_version < new_key_version
                && env.status == WrappedEnvelopeStatus::Active
            {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked_previous_envelopes += 1;
            }
        }

        let mut revoked_previous_workspace_wrapped_deks = 0u64;
        for wwd in guard.workspace_wrapped_deks.values_mut() {
            if wwd.workspace_id == *workspace_id
                && wwd.resource_id == *resource_id
                && wwd.key_version < new_key_version
                && wwd.status == WrappedEnvelopeStatus::Active
            {
                wwd.status = WrappedEnvelopeStatus::Revoked;
                wwd.revoked_at = Some(now);
                revoked_previous_workspace_wrapped_deks += 1;
            }
        }

        let stored_new_envelopes = u64::try_from(new_envelopes.len()).unwrap_or(u64::MAX);
        for env in new_envelopes {
            guard.envelopes.insert(env.envelope_id, env);
        }
        if let Some(rec) = persisted_commitment.as_ref() {
            guard.wkek_epoch_commitments.insert(
                (workspace_id.as_str().to_owned(), rec.wk_version),
                rec.clone(),
            );
        }

        let updated_resource = {
            let res = guard
                .resources
                .get_mut(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            res.current_blob_id = new_blob_id;
            res.current_key_version = new_key_version;
            res.updated_at = now;
            if is_manifest {
                res.wkek_epoch_status = WkekEpochStatus::Active;
                res.wkek_stale_reason = None;
                res.wkek_stale_since = None;
            }
            if let (Some(prev_sha), Some(sub)) = (verified_prev_sha, blob_commitment.as_ref()) {
                res.apply_blob_commitment(prev_sha, sub);
            }
            res.clone()
        };

        Ok((
            KeyRotationResult {
                resource: updated_resource,
                revoked_previous_envelopes,
                stored_new_envelopes,
                revoked_previous_workspace_wrapped_deks,
                workspace_wrapped_dek: None,
            },
            persisted_commitment,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn create_resource_with_workspace_wrapped_dek_and_commitment(
        &self,
        mut resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        let _ = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;
        validate_classification_tags(&resource.classification_tags)?;
        validate_opaque_resource_wkek_state(&resource)?;
        validate_opaque_resource_commitment_state(&resource)?;
        if resource.is_blob_committed() || resource.current_revision != 1 {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "initial resource creation must pass uncommitted defaults (current_revision = 1) and supply commitments via blob_commitment".to_owned(),
            });
        }
        validate_workspace_wrapped_dek(&wrapped_dek)?;
        ensure_active_workspace_wrapped_dek_status(&wrapped_dek)?;
        if wrapped_dek.workspace_id != resource.workspace_id
            || wrapped_dek.resource_id != resource.resource_id
        {
            return Err(ServerError::BadRequest {
                code: "INVALID_WORKSPACE_WRAPPED_DEK",
                message:
                    "workspace_wrapped_dek workspace_id and resource_id must match target resource"
                        .to_owned(),
            });
        }
        if wrapped_dek.key_version != resource.current_key_version {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_MISMATCH",
                message: format!(
                    "workspace_wrapped_dek key_version {} does not match resource key_version {}",
                    wrapped_dek.key_version, resource.current_key_version
                ),
            });
        }
        if let Some(sub) = blob_commitment.as_ref() {
            if sub.revision != 1 {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "initial resource create blob commitment must have revision = 1"
                        .to_owned(),
                });
            }
            if sub.expected_revision.is_some() {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "expected_revision is not permitted on resource create".to_owned(),
                });
            }
            let _ = blob_commitment_u64_to_pg_i64(sub.authority_seq, "commitment_authority_seq")?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_root_generation,
                "commitment_signer_root_generation",
            )?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_roster_seq,
                "commitment_signer_roster_seq",
            )?;
        } else if require_blob_commitments {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "VEIL_REQUIRE_BLOB_COMMITMENTS=true requires a signed BlobFreshnessCommitment on resource creation".to_owned(),
            });
        }

        // Strict total lock order: Policy (read) -> KeyVault (write) -> Identity (read).
        let policy_state = if blob_commitment.is_some() {
            self.linked_policy_state()
        } else {
            None
        };
        let policy_guard = match policy_state.as_ref() {
            Some(ps) => Some(ps.read().await),
            None => None,
        };
        let mut guard = self.state.write().await;

        let manifest_state = memory_workspace_wkek_epoch_state(&guard, &resource.workspace_id);
        validate_wk_version_against_manifest(
            manifest_state.as_ref().map(|s| s.wk_version),
            wrapped_dek.wk_version,
        )?;
        if require_pq_hybrid_wkek {
            ensure_memory_wkek_pq_hybrid_only(
                &guard,
                &resource.workspace_id,
                wrapped_dek.wk_version,
            )?;
        }
        if enforce_stale_wkek && let Some(ref epoch) = manifest_state {
            ensure_wkek_epoch_not_stale(
                &resource.workspace_id,
                epoch.status,
                epoch.stale_reason.as_deref(),
            )?;
        }

        let res_key = (
            resource.workspace_id.as_str().to_owned(),
            resource.resource_id.as_str().to_owned(),
        );
        if guard.resources.contains_key(&res_key) {
            return Err(ServerError::Conflict {
                code: "RESOURCE_ALREADY_EXISTS",
                message: "opaque resource already exists in this workspace".to_owned(),
            });
        }
        if guard
            .workspace_wrapped_deks
            .contains_key(&wrapped_dek.wrapped_dek_id)
        {
            return Err(ServerError::Conflict {
                code: "WRAPPED_DEK_ALREADY_EXISTS",
                message: "wrapped_dek_id already exists".to_owned(),
            });
        }
        let duplicate_slot = guard.workspace_wrapped_deks.values().any(|existing| {
            existing.workspace_id == wrapped_dek.workspace_id
                && existing.resource_id == wrapped_dek.resource_id
                && existing.key_version == wrapped_dek.key_version
        });
        if duplicate_slot {
            return Err(ServerError::Conflict {
                code: "WRAPPED_DEK_VERSION_CONFLICT",
                message: "a workspace_wrapped_dek already exists for this resource and key_version"
                    .to_owned(),
            });
        }

        if let Some(sub) = blob_commitment.as_ref() {
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment create requires linked InMemoryPolicyStore".to_owned(),
                )
            })?;
            let id_state = self.linked_identity_state().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment create requires linked InMemoryIdentityStore".to_owned(),
                )
            })?;
            let id_guard = id_state.read().await;
            verify_blob_commitment_mem(
                policy,
                &guard,
                &id_guard,
                &resource.workspace_id,
                &resource.resource_id,
                resource.current_key_version,
                &resource.current_blob_id,
                [0u8; 32],
                sub,
                false,
            )?;
            drop(id_guard);
            resource.apply_blob_commitment([0u8; 32], sub);
        }

        guard.resources.insert(res_key, resource.clone());
        guard
            .workspace_wrapped_deks
            .insert(wrapped_dek.wrapped_dek_id, wrapped_dek.clone());
        Ok((resource, wrapped_dek))
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools
    )]
    async fn rotate_resource_workspace_wrapped_dek_and_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        validate_workspace_wrapped_dek(&new_wrapped_dek)?;
        ensure_active_workspace_wrapped_dek_status(&new_wrapped_dek)?;
        if new_wrapped_dek.workspace_id != *workspace_id
            || new_wrapped_dek.resource_id != *resource_id
            || new_wrapped_dek.key_version != new_key_version
        {
            return Err(ServerError::BadRequest {
                code: "ENVELOPE_ROTATION_MISMATCH",
                message: "rotated workspace_wrapped_dek must match target workspace, resource, and key_version"
                    .to_owned(),
            });
        }

        // Strict total lock order: Policy (read) -> KeyVault (write) -> Identity (read).
        let policy_state = if blob_commitment.is_some() {
            self.linked_policy_state()
        } else {
            None
        };
        let policy_guard = match policy_state.as_ref() {
            Some(ps) => Some(ps.read().await),
            None => None,
        };
        let mut guard = self.state.write().await;

        let res_key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        let (existing_version, old_blob_sha256, old_revision, old_authority_seq) = {
            let res = guard
                .resources
                .get(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            (
                res.current_key_version,
                res.current_blob_sha256,
                res.current_revision,
                res.commitment_authority_seq,
            )
        };

        if require_existing_team_pool {
            let has_active_team_pool = guard.workspace_wrapped_deks.values().any(|rec| {
                rec.workspace_id == *workspace_id
                    && rec.resource_id == *resource_id
                    && rec.key_version == existing_version
                    && rec.status == WrappedEnvelopeStatus::Active
            });
            if !has_active_team_pool {
                return Err(ServerError::PolicyDenied {
                    code: "ROLE_INSUFFICIENT",
                    message: "editor lazy key rotation is only permitted on active team-pool workspace_wrapped_dek resources"
                        .to_owned(),
                });
            }
        }

        if let Some(expected_current) = expected_current_key_version
            && expected_current != existing_version
        {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_CONFLICT",
                message: format!(
                    "expected current_key_version {expected_current}, but server has {existing_version}"
                ),
            });
        }

        let manifest_state = memory_workspace_wkek_epoch_state(&guard, workspace_id);
        validate_wk_version_against_manifest(
            manifest_state.as_ref().map(|s| s.wk_version),
            new_wrapped_dek.wk_version,
        )?;
        if require_pq_hybrid_wkek {
            ensure_memory_wkek_pq_hybrid_only(&guard, workspace_id, new_wrapped_dek.wk_version)?;
        }
        if enforce_stale_wkek && let Some(ref epoch) = manifest_state {
            ensure_wkek_epoch_not_stale(workspace_id, epoch.status, epoch.stale_reason.as_deref())?;
        }

        validate_exact_next_key_version(existing_version, new_key_version, false)?;

        let verified_prev_sha = if let Some(sub) = blob_commitment.as_ref() {
            let prev_sha = evaluate_blob_commitment_transition(
                old_blob_sha256,
                old_revision,
                old_authority_seq,
                None,
                sub.expected_revision,
                sub.revision,
                sub.authority_seq,
                false,
            )?;
            let policy = policy_guard.as_ref().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment rotation requires linked InMemoryPolicyStore".to_owned(),
                )
            })?;
            let id_state = self.linked_identity_state().ok_or_else(|| {
                ServerError::Internal(
                    "blob commitment rotation requires linked InMemoryIdentityStore".to_owned(),
                )
            })?;
            let id_guard = id_state.read().await;
            verify_blob_commitment_mem(
                policy,
                &guard,
                &id_guard,
                workspace_id,
                resource_id,
                new_key_version,
                &new_blob_id,
                prev_sha,
                sub,
                false,
            )?;
            drop(id_guard);
            Some(prev_sha)
        } else if require_blob_commitments || old_blob_sha256.is_some() {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "a signed BlobFreshnessCommitment is required when rotating this resource"
                    .to_owned(),
            });
        } else {
            None
        };

        if guard
            .workspace_wrapped_deks
            .contains_key(&new_wrapped_dek.wrapped_dek_id)
        {
            return Err(ServerError::Conflict {
                code: "WRAPPED_DEK_ALREADY_EXISTS",
                message: "wrapped_dek_id already exists".to_owned(),
            });
        }
        let duplicate_slot = guard.workspace_wrapped_deks.values().any(|existing| {
            existing.workspace_id == *workspace_id
                && existing.resource_id == *resource_id
                && existing.key_version == new_key_version
        });
        if duplicate_slot {
            return Err(ServerError::Conflict {
                code: "WRAPPED_DEK_VERSION_CONFLICT",
                message: "a workspace_wrapped_dek already exists for this resource and key_version"
                    .to_owned(),
            });
        }

        let mut revoked_previous_envelopes = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.workspace_id == *workspace_id
                && env.resource_id == *resource_id
                && env.key_version < new_key_version
                && env.status == WrappedEnvelopeStatus::Active
            {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked_previous_envelopes += 1;
            }
        }

        let mut revoked_previous_workspace_wrapped_deks = 0u64;
        for wwd in guard.workspace_wrapped_deks.values_mut() {
            if wwd.workspace_id == *workspace_id
                && wwd.resource_id == *resource_id
                && wwd.key_version < new_key_version
                && wwd.status == WrappedEnvelopeStatus::Active
            {
                wwd.status = WrappedEnvelopeStatus::Revoked;
                wwd.revoked_at = Some(now);
                revoked_previous_workspace_wrapped_deks += 1;
            }
        }

        guard
            .workspace_wrapped_deks
            .insert(new_wrapped_dek.wrapped_dek_id, new_wrapped_dek.clone());

        let updated_resource = {
            let res = guard
                .resources
                .get_mut(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            res.current_blob_id = new_blob_id;
            res.current_key_version = new_key_version;
            res.updated_at = now;
            if let (Some(prev_sha), Some(sub)) = (verified_prev_sha, blob_commitment.as_ref()) {
                res.apply_blob_commitment(prev_sha, sub);
            }
            res.clone()
        };

        Ok(KeyRotationResult {
            resource: updated_resource,
            revoked_previous_envelopes,
            stored_new_envelopes: 0,
            revoked_previous_workspace_wrapped_deks,
            workspace_wrapped_dek: Some(new_wrapped_dek),
        })
    }

    async fn commit_resource_blob(
        &self,
        input: CommitResourceBlobInput,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        // Strict total lock order: Policy (read) -> KeyVault (write) -> Identity (read).
        let policy_state = self.linked_policy_state().ok_or_else(|| {
            ServerError::Internal(
                "commit_resource_blob requires linked InMemoryPolicyStore".to_owned(),
            )
        })?;
        let id_state = self.linked_identity_state().ok_or_else(|| {
            ServerError::Internal(
                "commit_resource_blob requires linked InMemoryIdentityStore".to_owned(),
            )
        })?;
        let policy_guard = policy_state.read().await;
        let mut guard = self.state.write().await;
        let id_guard = id_state.read().await;

        let res_key = (
            input.workspace_id.as_str().to_owned(),
            input.resource_id.as_str().to_owned(),
        );
        let is_manifest = is_workspace_manifest_resource_id(input.resource_id.as_str());
        let (
            old_blob_id,
            old_key_version,
            old_blob_sha256,
            old_revision,
            old_authority_seq,
            manifest_wkek_status,
            manifest_wkek_stale_reason,
        ) = {
            let res = guard
                .resources
                .get(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            (
                res.current_blob_id.clone(),
                res.current_key_version,
                res.current_blob_sha256,
                res.current_revision,
                res.commitment_authority_seq,
                res.wkek_epoch_status,
                res.wkek_stale_reason.clone(),
            )
        };

        if input.expected_blob_id != old_blob_id {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_blob_id `{}` does not match server current_blob_id `{}`",
                    input.expected_blob_id, old_blob_id
                ),
            });
        }
        if input.expected_key_version != old_key_version {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_key_version {} does not match server current_key_version {}",
                    input.expected_key_version, old_key_version
                ),
            });
        }
        if old_blob_sha256.is_some() && input.new_blob_id == input.expected_blob_id {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "new_blob_id must differ from expected_blob_id on committed blob updates"
                    .to_owned(),
            });
        }

        if input.enforce_stale_wkek {
            if is_manifest {
                ensure_wkek_epoch_not_stale(
                    &input.workspace_id,
                    manifest_wkek_status,
                    manifest_wkek_stale_reason.as_deref(),
                )?;
            } else {
                let is_team_pool = guard.workspace_wrapped_deks.values().any(|rec| {
                    rec.workspace_id == input.workspace_id
                        && rec.resource_id == input.resource_id
                        && rec.key_version == old_key_version
                        && rec.status == WrappedEnvelopeStatus::Active
                });
                if is_team_pool
                    && let Some(epoch) =
                        memory_workspace_wkek_epoch_state(&guard, &input.workspace_id)
                {
                    ensure_wkek_epoch_not_stale(
                        &input.workspace_id,
                        epoch.status,
                        epoch.stale_reason.as_deref(),
                    )?;
                }
            }
        }

        let prev_sha = evaluate_blob_commitment_transition(
            old_blob_sha256,
            old_revision,
            old_authority_seq,
            input.expected_blob_sha256,
            input.expected_revision,
            input.new_revision,
            input.authority_seq,
            true,
        )?;
        let sub = input.as_submission();
        verify_blob_commitment_mem(
            &policy_guard,
            &guard,
            &id_guard,
            &input.workspace_id,
            &input.resource_id,
            old_key_version,
            &input.new_blob_id,
            prev_sha,
            &sub,
            false,
        )?;
        drop(id_guard);

        let res = guard
            .resources
            .get_mut(&res_key)
            .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
        res.current_blob_id = input.new_blob_id;
        res.updated_at = input.now;
        res.apply_blob_commitment(prev_sha, &sub);
        Ok(res.clone())
    }

    async fn commit_resource_blob_legacy_unsigned(
        &self,
        input: CommitResourceBlobLegacyCasInput,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        // Strict total lock order: Policy (read) -> KeyVault (write).
        let policy_state = self.linked_policy_state().ok_or_else(|| {
            ServerError::Internal(
                "commit_resource_blob_legacy_unsigned requires linked InMemoryPolicyStore"
                    .to_owned(),
            )
        })?;
        let policy_guard = policy_state.read().await;
        let mut guard = self.state.write().await;

        let res_key = (
            input.workspace_id.as_str().to_owned(),
            input.resource_id.as_str().to_owned(),
        );
        let is_manifest = is_workspace_manifest_resource_id(input.resource_id.as_str());
        let (
            old_blob_id,
            old_key_version,
            old_blob_sha256,
            manifest_wkek_status,
            manifest_wkek_stale_reason,
        ) = {
            let res = guard
                .resources
                .get(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            (
                res.current_blob_id.clone(),
                res.current_key_version,
                res.current_blob_sha256,
                res.wkek_epoch_status,
                res.wkek_stale_reason.clone(),
            )
        };

        // Condition 3: workspace must have ZERO WorkspaceAuthorityStatement rows.
        if policy_guard
            .authority_statements
            .get(input.workspace_id.as_str())
            .is_some_and(|stmts| !stmts.is_empty())
        {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "workspace has signed authority statements; signed BlobFreshnessCommitment is required".to_owned(),
            });
        }

        // Condition 4: one-way ratchet — once committed, unsigned CAS is permanently disallowed.
        if old_blob_sha256.is_some() {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "resource already has a signed BlobFreshnessCommitment; unsigned CAS is not permitted".to_owned(),
            });
        }

        if input.expected_blob_id != old_blob_id {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_blob_id `{}` does not match server current_blob_id `{}`",
                    input.expected_blob_id, old_blob_id
                ),
            });
        }
        if input.expected_key_version != old_key_version {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_key_version {} does not match server current_key_version {}",
                    input.expected_key_version, old_key_version
                ),
            });
        }
        if input.new_blob_id == input.expected_blob_id {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "new_blob_id must differ from expected_blob_id on blob CAS updates"
                    .to_owned(),
            });
        }

        if input.enforce_stale_wkek {
            if is_manifest {
                ensure_wkek_epoch_not_stale(
                    &input.workspace_id,
                    manifest_wkek_status,
                    manifest_wkek_stale_reason.as_deref(),
                )?;
            } else {
                let is_team_pool = guard.workspace_wrapped_deks.values().any(|rec| {
                    rec.workspace_id == input.workspace_id
                        && rec.resource_id == input.resource_id
                        && rec.key_version == old_key_version
                        && rec.status == WrappedEnvelopeStatus::Active
                });
                if is_team_pool
                    && let Some(epoch) =
                        memory_workspace_wkek_epoch_state(&guard, &input.workspace_id)
                {
                    ensure_wkek_epoch_not_stale(
                        &input.workspace_id,
                        epoch.status,
                        epoch.stale_reason.as_deref(),
                    )?;
                }
            }
        }

        let res = guard
            .resources
            .get_mut(&res_key)
            .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
        res.current_blob_id = input.new_blob_id;
        res.updated_at = input.now;
        Ok(res.clone())
    }

    async fn acquire_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        holder_user_id: &UserId,
        holder_device_id: &DeviceId,
        holder_session_id: Uuid,
        ttl_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AcquireEditLeaseResult, ServerError> {
        ensure_non_manifest_edit_lease_resource(resource_id)?;
        let ttl_i64 = validate_edit_lease_ttl(ttl_secs)?;
        let now = truncate_to_micros(now);
        let expires_at = truncate_to_micros(now + TimeDelta::seconds(ttl_i64));

        let policy_state = self.linked_policy_state().ok_or_else(|| {
            ServerError::Internal(
                "in-memory policy store is not linked to key vault store".to_owned(),
            )
        })?;
        let id_state = self.linked_identity_state().ok_or_else(|| {
            ServerError::Internal(
                "in-memory identity store is not linked to key vault store".to_owned(),
            )
        })?;

        // Strict InMemory Lock DAG: Policy.read() -> KeyVault.write() -> Identity.read().
        let policy_guard = policy_state.read().await;
        let mut guard = self.state.write().await;
        let id_guard = id_state.read().await;

        verify_in_memory_edit_lease_auth(
            &policy_guard,
            &guard,
            &id_guard,
            &EditLeaseAuthCheck {
                workspace_id,
                resource_id,
                user_id: holder_user_id,
                device_id: holder_device_id,
                session_id: holder_session_id,
                require_ws_manage: false,
                step_up_assertion_id: None,
                now,
            },
        )?;

        let key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );

        maybe_prune_expired_edit_leases_mem_locked(
            &self.last_lease_prune_unix_secs,
            &mut guard,
            now,
        );

        if let Some(existing) = guard.edit_leases.get_mut(&key)
            && existing.expires_at > now
        {
            if existing.holder_user_id == *holder_user_id
                && existing.holder_device_id == *holder_device_id
            {
                if existing.acquired_at >= expires_at {
                    existing.acquired_at = now;
                }
                existing.expires_at = expires_at;
                return Ok(AcquireEditLeaseResult {
                    acquired: true,
                    workspace_id: existing.workspace_id.clone(),
                    resource_id: existing.resource_id.clone(),
                    holder_user_id: existing.holder_user_id.clone(),
                    holder_device_id: existing.holder_device_id.clone(),
                    lease_token: Some(existing.lease_token.clone()),
                    acquired_at: existing.acquired_at,
                    expires_at: existing.expires_at,
                });
            }
            return Ok(AcquireEditLeaseResult {
                acquired: false,
                workspace_id: existing.workspace_id.clone(),
                resource_id: existing.resource_id.clone(),
                holder_user_id: existing.holder_user_id.clone(),
                holder_device_id: existing.holder_device_id.clone(),
                lease_token: None,
                acquired_at: existing.acquired_at,
                expires_at: existing.expires_at,
            });
        }

        let lease_token = generate_opaque_token();
        let record = DocumentEditLeaseRecord {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            holder_user_id: holder_user_id.clone(),
            holder_device_id: holder_device_id.clone(),
            lease_token: lease_token.clone(),
            acquired_at: now,
            expires_at,
        };
        guard.edit_leases.insert(key, record);
        Ok(AcquireEditLeaseResult {
            acquired: true,
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            holder_user_id: holder_user_id.clone(),
            holder_device_id: holder_device_id.clone(),
            lease_token: Some(lease_token),
            acquired_at: now,
            expires_at,
        })
    }

    async fn release_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        caller_user_id: &UserId,
        caller_device_id: &DeviceId,
        caller_session_id: Uuid,
        force: bool,
        step_up_assertion_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<ReleaseEditLeaseResult, ServerError> {
        ensure_non_manifest_edit_lease_resource(resource_id)?;
        if force && step_up_assertion_id.is_none() {
            return Err(ServerError::TotpStepUpInvalid);
        }
        let now = truncate_to_micros(now);

        let policy_state = self.linked_policy_state().ok_or_else(|| {
            ServerError::Internal(
                "in-memory policy store is not linked to key vault store".to_owned(),
            )
        })?;
        let id_state = self.linked_identity_state().ok_or_else(|| {
            ServerError::Internal(
                "in-memory identity store is not linked to key vault store".to_owned(),
            )
        })?;

        // Strict InMemory Lock DAG: Policy.read() -> KeyVault.write() -> Identity.read().
        let policy_guard = policy_state.read().await;
        let mut guard = self.state.write().await;
        let id_guard = id_state.read().await;

        verify_in_memory_edit_lease_auth(
            &policy_guard,
            &guard,
            &id_guard,
            &EditLeaseAuthCheck {
                workspace_id,
                resource_id,
                user_id: caller_user_id,
                device_id: caller_device_id,
                session_id: caller_session_id,
                require_ws_manage: force,
                step_up_assertion_id,
                now,
            },
        )?;

        let key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );

        maybe_prune_expired_edit_leases_mem_locked(
            &self.last_lease_prune_unix_secs,
            &mut guard,
            now,
        );

        let Some(existing) = guard.edit_leases.get(&key) else {
            return Ok(ReleaseEditLeaseResult {
                released: false,
                previous_holder_user_id: None,
                previous_holder_device_id: None,
            });
        };
        if existing.expires_at <= now {
            guard.edit_leases.remove(&key);
            return Ok(ReleaseEditLeaseResult {
                released: false,
                previous_holder_user_id: None,
                previous_holder_device_id: None,
            });
        }
        if force
            || (existing.holder_user_id == *caller_user_id
                && existing.holder_device_id == *caller_device_id)
        {
            let prev_user = existing.holder_user_id.clone();
            let prev_dev = existing.holder_device_id.clone();
            guard.edit_leases.remove(&key);
            return Ok(ReleaseEditLeaseResult {
                released: true,
                previous_holder_user_id: Some(prev_user),
                previous_holder_device_id: Some(prev_dev),
            });
        }
        Ok(ReleaseEditLeaseResult {
            released: false,
            previous_holder_user_id: None,
            previous_holder_device_id: None,
        })
    }

    async fn get_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        now: DateTime<Utc>,
    ) -> Result<Option<EditLeaseView>, ServerError> {
        ensure_non_manifest_edit_lease_resource(resource_id)?;
        let now = truncate_to_micros(now);
        let guard = self.state.read().await;
        let key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        if !guard.resources.contains_key(&key) {
            return Err(ServerError::NotFound(
                "opaque resource not found".to_owned(),
            ));
        }
        Ok(guard
            .edit_leases
            .get(&key)
            .filter(|lease| lease.expires_at > now)
            .map(EditLeaseView::from))
    }

    async fn list_workspace_edit_leases(
        &self,
        workspace_id: &WorkspaceId,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<WorkspaceEditLeaseList, ServerError> {
        let limit = validate_edit_lease_list_limit(limit)?;
        let now = truncate_to_micros(now);
        self.maybe_prune_expired_edit_leases(now).await;

        let guard = self.state.read().await;
        let mut active: Vec<EditLeaseView> = guard
            .edit_leases
            .values()
            .filter(|lease| lease.workspace_id == *workspace_id && lease.expires_at > now)
            .map(EditLeaseView::from)
            .collect();
        active.sort_by(|a, b| a.resource_id.as_str().cmp(b.resource_id.as_str()));

        let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
        let truncated = active.len() > limit_usize;
        active.truncate(limit_usize);
        Ok(WorkspaceEditLeaseList {
            leases: active,
            truncated,
        })
    }
}

#[derive(Debug, Default)]
struct MemoryAuditState {
    entries: Vec<AuditLogEntry>,
    checkpoints: Vec<AuditCheckpointRecord>,
}

fn should_trigger_checkpoint(
    head_seq: i64,
    first_occurred_at: Option<DateTime<Utc>>,
    last_checkpoint: Option<(i64, DateTime<Utc>)>,
    now: DateTime<Utc>,
    interval_events: u64,
    interval_secs: u64,
    force: bool,
) -> bool {
    let interval_events_i64 = i64::try_from(interval_events).unwrap_or(i64::MAX);
    let interval_secs_delta = i64::try_from(interval_secs)
        .ok()
        .and_then(TimeDelta::try_seconds)
        .unwrap_or(TimeDelta::MAX);
    if let Some((last_head_seq, last_captured_at)) = last_checkpoint {
        if head_seq <= last_head_seq {
            return false;
        }
        if force {
            return true;
        }
        let events_since = head_seq.saturating_sub(last_head_seq);
        let elapsed = now.signed_duration_since(last_captured_at);
        events_since >= interval_events_i64 || elapsed >= interval_secs_delta
    } else {
        if head_seq <= 0 {
            return false;
        }
        if force {
            return true;
        }
        let events_reached = head_seq >= interval_events_i64;
        let time_reached = first_occurred_at
            .is_some_and(|first| now.signed_duration_since(first) >= interval_secs_delta);
        events_reached || time_reached
    }
}

/// Thread-safe in-memory [`AuditStore`] maintaining a tamper-evident SHA-256 chain
/// and signed `audit_log_checkpoints` under a single `RwLock` for atomic snapshots.
#[derive(Debug, Default)]
pub struct InMemoryAuditStore {
    state: RwLock<MemoryAuditState>,
}

impl InMemoryAuditStore {
    /// Creates an empty in-memory audit log store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AuditStore for InMemoryAuditStore {
    async fn append_audit_event(&self, event: NewAuditEvent) -> Result<AuditLogEntry, ServerError> {
        let mut guard = self.state.write().await;
        let (next_seq, prev_hash) = guard
            .entries
            .last()
            .map_or((1_i64, GENESIS_AUDIT_HASH), |last| {
                (last.seq + 1, last.entry_hash)
            });
        let entry = AuditLogEntry::from_event(next_seq, prev_hash, event);
        guard.entries.push(entry.clone());
        Ok(entry)
    }

    async fn list_audit_entries(
        &self,
        workspace_id: Option<&WorkspaceId>,
    ) -> Result<Vec<AuditLogEntry>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .entries
            .iter()
            .filter(|e| {
                workspace_id.is_none_or(|ws| e.workspace_id.as_deref() == Some(ws.as_str()))
            })
            .cloned()
            .collect())
    }

    async fn verify_chain(&self) -> Result<u64, ServerError> {
        let guard = self.state.read().await;
        verify_audit_chain(&guard.entries).map_err(|violation| {
            ServerError::Internal(format!("audit chain violation: {violation}"))
        })?;
        Ok(u64::try_from(guard.entries.len()).unwrap_or(u64::MAX))
    }

    async fn persist_audit_checkpoint_if_needed(
        &self,
        signer: &AuditCheckpointSigner,
        captured_at: DateTime<Utc>,
        interval_events: u64,
        interval_secs: u64,
        force: bool,
    ) -> Result<Option<AuditCheckpointRecord>, ServerError> {
        let mut guard = self.state.write().await;
        let Some(head) = guard.entries.last() else {
            return Ok(None);
        };
        let head_seq = head.seq;
        let head_entry_hash = head.entry_hash;
        let first_occurred_at = guard.entries.first().map(|e| e.occurred_at);
        let now = truncate_to_micros(captured_at);

        let last_cp = guard.checkpoints.last();
        let last_summary = last_cp.map(|cp| (cp.head_seq, cp.captured_at));
        if !should_trigger_checkpoint(
            head_seq,
            first_occurred_at,
            last_summary,
            now,
            interval_events,
            interval_secs,
            force,
        ) {
            return Ok(None);
        }

        let (next_id, prev_checkpoint_hash) = match last_cp {
            Some(prev) => {
                let next_id = prev.checkpoint_id.checked_add(1).ok_or_else(|| {
                    ServerError::Internal("audit checkpoint_id overflow".to_owned())
                })?;
                (next_id, prev.checkpoint_hash)
            }
            None => (1_u64, [0u8; 32]),
        };

        let record = signer.sign_checkpoint(
            next_id,
            head_seq,
            head_entry_hash,
            prev_checkpoint_hash,
            now,
        )?;

        // Mirror Migration 0013 constraints identically in memory.
        if !guard.entries.iter().any(|e| e.seq == record.head_seq) {
            return Err(ServerError::Internal(format!(
                "audit checkpoint head_seq {} missing from audit_log",
                record.head_seq
            )));
        }
        if guard.checkpoints.iter().any(|cp| {
            cp.head_seq == record.head_seq
                || bool::from(cp.checkpoint_hash.ct_eq(&record.checkpoint_hash))
        }) {
            return Err(ServerError::Conflict {
                code: "AUDIT_CHECKPOINT_CONFLICT",
                message: "duplicate audit checkpoint head_seq or checkpoint_hash".to_owned(),
            });
        }

        guard.checkpoints.push(record.clone());
        Ok(Some(record))
    }

    async fn list_unanchored_checkpoints(
        &self,
        limit: usize,
    ) -> Result<Vec<AuditCheckpointRecord>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .checkpoints
            .iter()
            .filter(|cp| cp.external_anchor_uri.is_none())
            .take(limit)
            .cloned()
            .collect())
    }

    async fn oldest_unanchored_checkpoint_captured_at(
        &self,
    ) -> Result<Option<DateTime<Utc>>, ServerError> {
        let guard = self.state.read().await;
        Ok(guard
            .checkpoints
            .iter()
            .filter(|cp| cp.external_anchor_uri.is_none())
            .map(|cp| cp.captured_at)
            .min())
    }

    async fn mark_checkpoint_anchored(
        &self,
        checkpoint_id: u64,
        external_anchor_uri: &str,
        external_anchor_receipt: &str,
    ) -> Result<bool, ServerError> {
        let _ = u64_to_pg_i64(checkpoint_id, "checkpoint_id")?;
        let mut guard = self.state.write().await;
        if let Some(cp) = guard
            .checkpoints
            .iter_mut()
            .find(|cp| cp.checkpoint_id == checkpoint_id && cp.external_anchor_uri.is_none())
        {
            cp.external_anchor_uri = Some(external_anchor_uri.to_owned());
            cp.external_anchor_receipt = Some(external_anchor_receipt.to_owned());
            return Ok(true);
        }
        Ok(false)
    }

    async fn read_audit_checkpoint_snapshot(
        &self,
        since_seq: Option<i64>,
        anchor_checkpoint_id: Option<u64>,
        since_checkpoint_id: Option<u64>,
        entries_limit: u32,
        checkpoints_limit: u32,
    ) -> Result<AuditCheckpointSnapshot, ServerError> {
        if entries_limit == 0 || entries_limit > MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT {
            return Err(ServerError::BadRequest {
                code: "INVALID_QUERY_PARAM",
                message: format!("limit must be within 1..={MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT}"),
            });
        }
        if checkpoints_limit == 0 || checkpoints_limit > MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT {
            return Err(ServerError::BadRequest {
                code: "INVALID_QUERY_PARAM",
                message: format!(
                    "checkpoints_limit must be within 1..={MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT}"
                ),
            });
        }
        if let Some(anchor_id) = anchor_checkpoint_id {
            let _ = u64_to_pg_i64(anchor_id, "anchor_checkpoint_id")?;
        }
        if let Some(since_id) = since_checkpoint_id {
            let _ = u64_to_pg_i64(since_id, "since_checkpoint_id")?;
        }
        let guard = self.state.read().await;
        let head_seq = guard.entries.last().map_or(0_i64, |e| e.seq);
        let latest_checkpoint = guard.checkpoints.last().cloned();
        let anchor_checkpoint = anchor_checkpoint_id.and_then(|id| {
            guard
                .checkpoints
                .iter()
                .find(|cp| cp.checkpoint_id == id)
                .cloned()
        });
        let mut anchor_head_entry_hash = anchor_checkpoint.as_ref().and_then(|ac| {
            guard
                .entries
                .iter()
                .find(|e| e.seq == ac.head_seq)
                .map(|e| e.entry_hash)
        });

        let cp_cap = usize::try_from(checkpoints_limit).unwrap_or(usize::MAX);
        let start_cp_id = since_checkpoint_id.or(anchor_checkpoint_id);
        let mut checkpoints: Vec<AuditCheckpointRecord> = guard
            .checkpoints
            .iter()
            .filter(|cp| start_cp_id.is_none_or(|min_id| cp.checkpoint_id >= min_id))
            .take(cp_cap.saturating_add(1))
            .cloned()
            .collect();
        let has_more_checkpoints = checkpoints.len() > cp_cap;
        if has_more_checkpoints {
            checkpoints.truncate(cp_cap);
        }

        let entry_cap = usize::try_from(entries_limit).unwrap_or(usize::MAX);
        let effective_since_seq = since_seq.unwrap_or(0).max(0);
        let mut chain_entries_segment: Vec<AuditLogEntry> = guard
            .entries
            .iter()
            .filter(|e| e.seq > effective_since_seq)
            .take(entry_cap.saturating_add(1))
            .cloned()
            .collect();
        let has_more_entries = chain_entries_segment.len() > entry_cap;
        if has_more_entries {
            chain_entries_segment.truncate(entry_cap);
        }

        let segment_boundary_prev_hash =
            if effective_since_seq > 0 && effective_since_seq <= head_seq {
                guard
                    .entries
                    .iter()
                    .find(|e| e.seq == effective_since_seq)
                    .map(|e| e.entry_hash)
            } else {
                None
            };
        if anchor_head_entry_hash.is_none() && anchor_checkpoint_id.is_none() {
            anchor_head_entry_hash = segment_boundary_prev_hash;
        }

        Ok(AuditCheckpointSnapshot {
            head_seq,
            latest_checkpoint,
            anchor_checkpoint,
            anchor_head_entry_hash,
            checkpoints,
            chain_entries_segment,
            has_more_entries,
            has_more_checkpoints,
            segment_boundary_prev_hash,
        })
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL PolicyStore, KeyVaultStore & AuditStore (SQLx + Migration 0002)
// ---------------------------------------------------------------------------

/// Production PostgreSQL [`PolicyStore`] backed by `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresPolicyStore {
    pool: PgPool,
}

impl PostgresPolicyStore {
    /// Wraps an existing `sqlx::PgPool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// Production PostgreSQL [`KeyVaultStore`] backed by `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresKeyVaultStore {
    pool: PgPool,
    max_devices_per_user: usize,
    last_lease_prune_unix_secs: Arc<AtomicI64>,
}

impl PostgresKeyVaultStore {
    /// Wraps an existing `sqlx::PgPool` with the default per-user device quota.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self::with_max_devices_per_user(pool, DEFAULT_MAX_DEVICES_PER_USER)
    }

    /// Wraps an existing `sqlx::PgPool` enforcing an explicit per-user registered
    /// device quota (clamped to at least 1).
    #[must_use]
    pub fn with_max_devices_per_user(pool: PgPool, max_devices_per_user: usize) -> Self {
        let clamped = if max_devices_per_user == 0 {
            1
        } else {
            max_devices_per_user
        };
        Self {
            pool,
            max_devices_per_user: clamped,
            last_lease_prune_unix_secs: Arc::new(AtomicI64::new(i64::MIN)),
        }
    }

    /// Returns the configured maximum number of registered devices per user.
    #[must_use]
    pub const fn max_devices_per_user(&self) -> usize {
        self.max_devices_per_user
    }

    /// Deletes up to `EDIT_LEASE_PRUNE_BATCH_LIMIT` (500) expired rows (`expires_at <= now`)
    /// from `document_edit_leases` using `FOR UPDATE SKIP LOCKED` outside any caller transaction
    /// so inline pruning never blocks or deadlocks with active lease or revocation transactions.
    pub async fn prune_expired_edit_leases(&self, now: DateTime<Utc>) -> Result<u64, ServerError> {
        let now = truncate_to_micros(now);
        let deleted = sqlx::query(
            "WITH expired AS ( \
                 SELECT workspace_id, resource_id \
                 FROM document_edit_leases \
                 WHERE expires_at <= $1 \
                 ORDER BY expires_at ASC, workspace_id ASC, resource_id ASC \
                 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED \
             ) \
             DELETE FROM document_edit_leases l \
             USING expired e \
             WHERE l.workspace_id = e.workspace_id \
               AND l.resource_id = e.resource_id",
        )
        .bind(now)
        .bind(EDIT_LEASE_PRUNE_BATCH_LIMIT)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("prune expired document_edit_leases", &err))?
        .rows_affected();
        Ok(deleted)
    }

    async fn maybe_prune_expired_edit_leases(&self, now: DateTime<Utc>) {
        let now_secs = now.timestamp();
        let prev = self.last_lease_prune_unix_secs.load(Ordering::Relaxed);
        if now_secs.saturating_sub(prev) < EDIT_LEASE_PRUNE_INTERVAL_SECS {
            return;
        }
        if self
            .last_lease_prune_unix_secs
            .compare_exchange(prev, now_secs, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
            && let Err(err) = self.prune_expired_edit_leases(now).await
        {
            tracing::warn!(
                error = %err,
                "opportunistic pruning of expired document_edit_leases failed"
            );
        }
    }
}

/// Production PostgreSQL [`AuditStore`] backed by `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresAuditStore {
    pool: PgPool,
}

impl PostgresAuditStore {
    /// Wraps an existing `sqlx::PgPool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn u32_to_pg_i32(value: u32, field: &'static str) -> Result<i32, ServerError> {
    i32::try_from(value).map_err(|_| ServerError::BadRequest {
        code: "INVALID_KEY_VERSION",
        message: format!("{field} exceeds supported 32-bit range"),
    })
}

fn pg_i32_to_u32(value: i32, field: &'static str) -> Result<u32, ServerError> {
    u32::try_from(value)
        .map_err(|_| ServerError::Internal(format!("negative {field} in database: {value}")))
}

fn parse_workspace_role_row(
    row: &sqlx::postgres::PgRow,
) -> Result<WorkspaceRoleAssignment, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read workspace_roles.workspace_id", &e))?;
    let raw_res: String = row
        .try_get("resource_id")
        .map_err(|e| map_sqlx_err("read workspace_roles.resource_id", &e))?;
    let raw_user: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read workspace_roles.user_id", &e))?;
    let raw_role: String = row
        .try_get("role")
        .map_err(|e| map_sqlx_err("read workspace_roles.role", &e))?;
    let raw_granter: String = row
        .try_get("granted_by")
        .map_err(|e| map_sqlx_err("read workspace_roles.granted_by", &e))?;

    let resource_id = if raw_res.is_empty() {
        None
    } else {
        Some(ResourceId::new(raw_res)?)
    };

    Ok(WorkspaceRoleAssignment {
        workspace_id: WorkspaceId::new(raw_ws)?,
        resource_id,
        user_id: UserId::new(raw_user)?,
        role: WorkspaceRole::from_db_str(&raw_role)?,
        granted_by: UserId::new(raw_granter)?,
        granted_at: row
            .try_get("granted_at")
            .map_err(|e| map_sqlx_err("read workspace_roles.granted_at", &e))?,
        revoked_at: row
            .try_get("revoked_at")
            .map_err(|e| map_sqlx_err("read workspace_roles.revoked_at", &e))?,
    })
}

fn parse_abac_rule_row(row: &sqlx::postgres::PgRow) -> Result<AbacRule, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read abac_policies.workspace_id", &e))?;
    let raw_res: Option<String> = row
        .try_get("resource_id")
        .map_err(|e| map_sqlx_err("read abac_policies.resource_id", &e))?;
    let raw_effect: String = row
        .try_get("effect")
        .map_err(|e| map_sqlx_err("read abac_policies.effect", &e))?;
    let raw_cond: String = row
        .try_get("conditions_json")
        .map_err(|e| map_sqlx_err("read abac_policies.conditions_json", &e))?;
    let raw_caps: Option<String> = row
        .try_get("capabilities_json")
        .map_err(|e| map_sqlx_err("read abac_policies.capabilities_json", &e))?;
    let raw_creator: String = row
        .try_get("created_by")
        .map_err(|e| map_sqlx_err("read abac_policies.created_by", &e))?;

    let condition: AbacCondition = serde_json::from_str(&raw_cond)
        .map_err(|e| ServerError::Internal(format!("invalid abac conditions_json: {e}")))?;
    let capabilities: Option<CapabilityConstraints> = raw_caps
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| ServerError::Internal(format!("invalid abac capabilities_json: {e}")))?;

    Ok(AbacRule {
        rule_id: row
            .try_get("rule_id")
            .map_err(|e| map_sqlx_err("read abac_policies.rule_id", &e))?,
        workspace_id: WorkspaceId::new(raw_ws)?,
        resource_id: raw_res.map(ResourceId::new).transpose()?,
        effect: AbacEffect::from_db_str(&raw_effect)?,
        priority: row
            .try_get("priority")
            .map_err(|e| map_sqlx_err("read abac_policies.priority", &e))?,
        condition,
        capabilities,
        enabled: row
            .try_get("enabled")
            .map_err(|e| map_sqlx_err("read abac_policies.enabled", &e))?,
        created_by: UserId::new(raw_creator)?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("read abac_policies.created_at", &e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_err("read abac_policies.updated_at", &e))?,
    })
}

fn parse_device_key_row(row: &sqlx::postgres::PgRow) -> Result<DevicePublicKeyRecord, ServerError> {
    let raw_device: String = row
        .try_get("device_id")
        .map_err(|e| map_sqlx_err("read device_public_keys.device_id", &e))?;
    let raw_user: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read device_public_keys.user_id", &e))?;
    let pk_vec: Vec<u8> = row
        .try_get("public_key_x25519")
        .map_err(|e| map_sqlx_err("read device_public_keys.public_key_x25519", &e))?;
    let public_key_mlkem768: Option<Vec<u8>> = row
        .try_get("public_key_mlkem768")
        .map_err(|e| map_sqlx_err("read device_public_keys.public_key_mlkem768", &e))?;
    let public_key_ed25519_vec: Option<Vec<u8>> = row
        .try_get("public_key_ed25519")
        .map_err(|e| map_sqlx_err("read device_public_keys.public_key_ed25519", &e))?;
    let public_key_ed25519 = public_key_ed25519_vec
        .as_deref()
        .map(|bytes| bytes_to_array::<ED25519_PUBLIC_KEY_LEN>(bytes, "public_key_ed25519"))
        .transpose()?;
    let raw_algo: String = row
        .try_get("algorithm")
        .map_err(|e| map_sqlx_err("read device_public_keys.algorithm", &e))?;
    let raw_posture: String = row
        .try_get("trust_posture")
        .map_err(|e| map_sqlx_err("read device_public_keys.trust_posture", &e))?;
    let raw_hw_posture: String = row
        .try_get("hardware_isolation_posture")
        .map_err(|e| map_sqlx_err("read device_public_keys.hardware_isolation_posture", &e))?;
    let raw_status: String = row
        .try_get("status")
        .map_err(|e| map_sqlx_err("read device_public_keys.status", &e))?;

    let algorithm = DevicePublicKeyAlgorithm::from_db_str(&raw_algo)?;
    match (algorithm, public_key_mlkem768.as_deref()) {
        (DevicePublicKeyAlgorithm::X25519, None) => {}
        (DevicePublicKeyAlgorithm::X25519, Some(_)) => {
            return Err(ServerError::Internal(
                "corrupted device_public_keys row: classical x25519 device unexpectedly has public_key_mlkem768"
                    .to_owned(),
            ));
        }
        (DevicePublicKeyAlgorithm::X25519MlKem768, Some(bytes))
            if bytes.len() == MLKEM768_PUBLIC_KEY_LEN => {}
        (DevicePublicKeyAlgorithm::X25519MlKem768, Some(bytes)) => {
            return Err(ServerError::Internal(format!(
                "corrupted device_public_keys.public_key_mlkem768 length: expected {MLKEM768_PUBLIC_KEY_LEN}, got {}",
                bytes.len()
            )));
        }
        (DevicePublicKeyAlgorithm::X25519MlKem768, None) => {
            return Err(ServerError::Internal(
                "corrupted device_public_keys row: hybrid x25519-mlkem768 device missing public_key_mlkem768"
                    .to_owned(),
            ));
        }
    }

    Ok(DevicePublicKeyRecord {
        device_id: DeviceId::new(raw_device)?,
        user_id: UserId::new(raw_user)?,
        public_key_x25519: bytes_to_array(&pk_vec, "public_key_x25519")?,
        public_key_mlkem768,
        public_key_ed25519,
        algorithm,
        trust_posture: DeviceTrustPosture::from_db_str(&raw_posture)?,
        hardware_isolation_posture: HardwareIsolationPosture::from_db_str(&raw_hw_posture)?,
        label: row
            .try_get("label")
            .map_err(|e| map_sqlx_err("read device_public_keys.label", &e))?,
        status: DeviceKeyStatus::from_db_str(&raw_status)?,
        enrolled_at: row
            .try_get("enrolled_at")
            .map_err(|e| map_sqlx_err("read device_public_keys.enrolled_at", &e))?,
        revoked_at: row
            .try_get("revoked_at")
            .map_err(|e| map_sqlx_err("read device_public_keys.revoked_at", &e))?,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_opaque_resource_row(
    row: &sqlx::postgres::PgRow,
) -> Result<OpaqueResourceRecord, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read opaque_resources.workspace_id", &e))?;
    let raw_res: String = row
        .try_get("resource_id")
        .map_err(|e| map_sqlx_err("read opaque_resources.resource_id", &e))?;
    let raw_blob: String = row
        .try_get("current_blob_id")
        .map_err(|e| map_sqlx_err("read opaque_resources.current_blob_id", &e))?;
    let raw_ver: i32 = row
        .try_get("current_key_version")
        .map_err(|e| map_sqlx_err("read opaque_resources.current_key_version", &e))?;
    let raw_tags: String = row
        .try_get("classification_tags_json")
        .map_err(|e| map_sqlx_err("read opaque_resources.classification_tags_json", &e))?;
    let raw_creator: String = row
        .try_get("created_by")
        .map_err(|e| map_sqlx_err("read opaque_resources.created_by", &e))?;

    let classification_tags: Vec<String> = serde_json::from_str(&raw_tags).map_err(|e| {
        ServerError::Internal(format!(
            "invalid opaque_resources.classification_tags_json: {e}"
        ))
    })?;
    let current_blob_id = BlobId::new(raw_blob)
        .map_err(|e| ServerError::Internal(format!("invalid current_blob_id in database: {e}")))?;
    let raw_epoch_status: String = row
        .try_get("wkek_epoch_status")
        .map_err(|e| map_sqlx_err("read opaque_resources.wkek_epoch_status", &e))?;
    let wkek_epoch_status = WkekEpochStatus::from_db_str(&raw_epoch_status)?;
    let wkek_stale_reason: Option<String> = row
        .try_get("wkek_stale_reason")
        .map_err(|e| map_sqlx_err("read opaque_resources.wkek_stale_reason", &e))?;
    let wkek_stale_since: Option<DateTime<Utc>> = row
        .try_get("wkek_stale_since")
        .map_err(|e| map_sqlx_err("read opaque_resources.wkek_stale_since", &e))?;

    let raw_blob_sha: Option<Vec<u8>> = row
        .try_get("current_blob_sha256")
        .map_err(|e| map_sqlx_err("read opaque_resources.current_blob_sha256", &e))?;
    let current_blob_sha256 = raw_blob_sha
        .as_deref()
        .map(|b| pg_bytes_to_array::<32>(b, "opaque_resources.current_blob_sha256"))
        .transpose()?;
    let raw_prev_sha: Option<Vec<u8>> = row
        .try_get("prev_blob_sha256")
        .map_err(|e| map_sqlx_err("read opaque_resources.prev_blob_sha256", &e))?;
    let prev_blob_sha256 = raw_prev_sha
        .as_deref()
        .map(|b| pg_bytes_to_array::<32>(b, "opaque_resources.prev_blob_sha256"))
        .transpose()?;
    let raw_current_revision: i64 = row
        .try_get("current_revision")
        .map_err(|e| map_sqlx_err("read opaque_resources.current_revision", &e))?;
    let current_revision =
        pg_i64_to_u64(raw_current_revision, "opaque_resources.current_revision")?;

    let raw_auth_seq: Option<i64> = row
        .try_get("commitment_authority_seq")
        .map_err(|e| map_sqlx_err("read opaque_resources.commitment_authority_seq", &e))?;
    let commitment_authority_seq = raw_auth_seq
        .map(|v| pg_i64_to_u64(v, "opaque_resources.commitment_authority_seq"))
        .transpose()?;
    let raw_signer_uid: Option<String> = row
        .try_get("commitment_signer_user_id")
        .map_err(|e| map_sqlx_err("read opaque_resources.commitment_signer_user_id", &e))?;
    let commitment_signer_user_id = raw_signer_uid
        .map(|s| {
            UserId::new(s).map_err(|e| {
                ServerError::Internal(format!(
                    "invalid commitment_signer_user_id in database: {e}"
                ))
            })
        })
        .transpose()?;
    let raw_root_gen: Option<i64> =
        row.try_get("commitment_signer_root_generation")
            .map_err(|e| {
                map_sqlx_err(
                    "read opaque_resources.commitment_signer_root_generation",
                    &e,
                )
            })?;
    let commitment_signer_root_generation = raw_root_gen
        .map(|v| pg_i64_to_u64(v, "opaque_resources.commitment_signer_root_generation"))
        .transpose()?;
    let raw_roster_seq: Option<i64> = row
        .try_get("commitment_signer_roster_seq")
        .map_err(|e| map_sqlx_err("read opaque_resources.commitment_signer_roster_seq", &e))?;
    let commitment_signer_roster_seq = raw_roster_seq
        .map(|v| pg_i64_to_u64(v, "opaque_resources.commitment_signer_roster_seq"))
        .transpose()?;
    let raw_signer_dev: Option<String> = row
        .try_get("commitment_signer_device_id")
        .map_err(|e| map_sqlx_err("read opaque_resources.commitment_signer_device_id", &e))?;
    let commitment_signer_device_id = raw_signer_dev
        .map(|s| {
            DeviceId::new(s).map_err(|e| {
                ServerError::Internal(format!(
                    "invalid commitment_signer_device_id in database: {e}"
                ))
            })
        })
        .transpose()?;
    let raw_sig_alg: Option<String> = row
        .try_get("commitment_signature_algorithm")
        .map_err(|e| map_sqlx_err("read opaque_resources.commitment_signature_algorithm", &e))?;
    let commitment_signature_algorithm = raw_sig_alg
        .as_deref()
        .map(|s| {
            SigningAlgorithm::from_str_name(s).map_err(|e| {
                ServerError::Internal(format!(
                    "invalid commitment_signature_algorithm in database: {e}"
                ))
            })
        })
        .transpose()?;
    let raw_sig: Option<Vec<u8>> = row
        .try_get("commitment_signature")
        .map_err(|e| map_sqlx_err("read opaque_resources.commitment_signature", &e))?;
    let commitment_signature = raw_sig
        .as_deref()
        .map(|b| pg_bytes_to_array::<64>(b, "opaque_resources.commitment_signature"))
        .transpose()?;
    let commitment_pq_signature: Option<Vec<u8>> = row
        .try_get("commitment_pq_signature")
        .map_err(|e| map_sqlx_err("read opaque_resources.commitment_pq_signature", &e))?;

    let record = OpaqueResourceRecord {
        workspace_id: WorkspaceId::new(raw_ws)?,
        resource_id: ResourceId::new(raw_res)?,
        current_blob_id,
        current_key_version: pg_i32_to_u32(raw_ver, "current_key_version")?,
        classification_tags,
        created_by: UserId::new(raw_creator)?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("read opaque_resources.created_at", &e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_err("read opaque_resources.updated_at", &e))?,
        wkek_epoch_status,
        wkek_stale_reason,
        wkek_stale_since,
        current_blob_sha256,
        prev_blob_sha256,
        current_revision,
        commitment_authority_seq,
        commitment_signer_user_id,
        commitment_signer_root_generation,
        commitment_signer_roster_seq,
        commitment_signer_device_id,
        commitment_signature_algorithm,
        commitment_signature,
        commitment_pq_signature,
    };
    validate_opaque_resource_commitment_state(&record).map_err(|e| {
        ServerError::Internal(format!(
            "inconsistent opaque_resources commitment state in database: {e}"
        ))
    })?;
    Ok(record)
}

fn parse_wrapped_envelope_row(
    row: &sqlx::postgres::PgRow,
) -> Result<WrappedKeyEnvelopeRecord, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.workspace_id", &e))?;
    let raw_res: String = row
        .try_get("resource_id")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.resource_id", &e))?;
    let raw_user: String = row
        .try_get("recipient_user_id")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.recipient_user_id", &e))?;
    let raw_dev: String = row
        .try_get("recipient_device_id")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.recipient_device_id", &e))?;
    let raw_ver: i32 = row
        .try_get("key_version")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.key_version", &e))?;
    let raw_wrap: String = row
        .try_get("wrap_algorithm")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.wrap_algorithm", &e))?;
    let raw_suite: String = row
        .try_get("payload_cipher_suite")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.payload_cipher_suite", &e))?;
    let eph_vec: Vec<u8> = row
        .try_get("ephemeral_public_key")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.ephemeral_public_key", &e))?;
    let kem_ciphertext: Option<Vec<u8>> = row
        .try_get("kem_ciphertext")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.kem_ciphertext", &e))?;
    let nonce_vec: Vec<u8> = row
        .try_get("nonce")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.nonce", &e))?;
    let tag_vec: Vec<u8> = row
        .try_get("integrity_tag")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.integrity_tag", &e))?;
    let raw_status: String = row
        .try_get("status")
        .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.status", &e))?;

    let wrap_algorithm = parse_wrap_algorithm(&raw_wrap)?;
    match (wrap_algorithm.is_hybrid(), kem_ciphertext.as_deref()) {
        (false, None) => {}
        (false, Some(_)) => {
            return Err(ServerError::Internal(
                "corrupted wrapped_key_envelopes row: classical envelope unexpectedly has kem_ciphertext"
                    .to_owned(),
            ));
        }
        (true, Some(bytes)) if bytes.len() == MLKEM768_CIPHERTEXT_LEN => {}
        (true, Some(bytes)) => {
            return Err(ServerError::Internal(format!(
                "corrupted wrapped_key_envelopes.kem_ciphertext length: expected {MLKEM768_CIPHERTEXT_LEN}, got {}",
                bytes.len()
            )));
        }
        (true, None) => {
            return Err(ServerError::Internal(
                "corrupted wrapped_key_envelopes row: hybrid envelope missing kem_ciphertext"
                    .to_owned(),
            ));
        }
    }

    Ok(WrappedKeyEnvelopeRecord {
        envelope_id: row
            .try_get("envelope_id")
            .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.envelope_id", &e))?,
        workspace_id: WorkspaceId::new(raw_ws)?,
        resource_id: ResourceId::new(raw_res)?,
        recipient_user_id: UserId::new(raw_user)?,
        recipient_device_id: DeviceId::new(raw_dev)?,
        key_version: pg_i32_to_u32(raw_ver, "key_version")?,
        wrap_algorithm,
        payload_cipher_suite: parse_cipher_suite(&raw_suite)?,
        ephemeral_public_key: bytes_to_array(&eph_vec, "ephemeral_public_key")?,
        kem_ciphertext,
        nonce: bytes_to_array(&nonce_vec, "nonce")?,
        wrapped_key_ciphertext: row
            .try_get("wrapped_key_ciphertext")
            .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.wrapped_key_ciphertext", &e))?,
        integrity_tag: bytes_to_array(&tag_vec, "integrity_tag")?,
        aad_context: row
            .try_get("aad_context")
            .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.aad_context", &e))?,
        status: WrappedEnvelopeStatus::from_db_str(&raw_status)?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.created_at", &e))?,
        revoked_at: row
            .try_get("revoked_at")
            .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.revoked_at", &e))?,
    })
}

fn parse_workspace_wrapped_dek_row(
    row: &sqlx::postgres::PgRow,
) -> Result<WorkspaceWrappedDekRecord, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.workspace_id", &e))?;
    let raw_res: String = row
        .try_get("resource_id")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.resource_id", &e))?;
    let raw_ver: i32 = row
        .try_get("key_version")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.key_version", &e))?;
    let raw_wk_ver: i32 = row
        .try_get("wk_version")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.wk_version", &e))?;
    let raw_wrap: String = row
        .try_get("wrap_algorithm")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.wrap_algorithm", &e))?;
    let raw_suite: String = row
        .try_get("payload_cipher_suite")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.payload_cipher_suite", &e))?;
    let nonce_vec: Vec<u8> = row
        .try_get("nonce")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.nonce", &e))?;
    let tag_vec: Vec<u8> = row
        .try_get("integrity_tag")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.integrity_tag", &e))?;
    let raw_status: String = row
        .try_get("status")
        .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.status", &e))?;

    Ok(WorkspaceWrappedDekRecord {
        wrapped_dek_id: row
            .try_get("wrapped_dek_id")
            .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.wrapped_dek_id", &e))?,
        workspace_id: WorkspaceId::new(raw_ws)?,
        resource_id: ResourceId::new(raw_res)?,
        key_version: pg_i32_to_u32(raw_ver, "key_version")?,
        wk_version: pg_i32_to_u32(raw_wk_ver, "wk_version")?,
        wrap_algorithm: parse_symmetric_wrap_algorithm(&raw_wrap)?,
        payload_cipher_suite: parse_cipher_suite(&raw_suite)?,
        nonce: bytes_to_array(&nonce_vec, "nonce")?,
        wrapped_dek_ciphertext: row
            .try_get("wrapped_dek_ciphertext")
            .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.wrapped_dek_ciphertext", &e))?,
        integrity_tag: bytes_to_array(&tag_vec, "integrity_tag")?,
        aad_context: row
            .try_get("aad_context")
            .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.aad_context", &e))?,
        status: WrappedEnvelopeStatus::from_db_str(&raw_status)?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.created_at", &e))?,
        revoked_at: row
            .try_get("revoked_at")
            .map_err(|e| map_sqlx_err("read workspace_wrapped_deks.revoked_at", &e))?,
    })
}

fn parse_audit_log_row(row: &sqlx::postgres::PgRow) -> Result<AuditLogEntry, ServerError> {
    let raw_meta: String = row
        .try_get("metadata_json")
        .map_err(|e| map_sqlx_err("read audit_log.metadata_json", &e))?;
    let metadata_json: serde_json::Value = serde_json::from_str(&raw_meta)
        .map_err(|e| ServerError::Internal(format!("invalid audit_log.metadata_json: {e}")))?;
    let prev_vec: Vec<u8> = row
        .try_get("prev_hash")
        .map_err(|e| map_sqlx_err("read audit_log.prev_hash", &e))?;
    let entry_vec: Vec<u8> = row
        .try_get("entry_hash")
        .map_err(|e| map_sqlx_err("read audit_log.entry_hash", &e))?;
    let occurred_at: DateTime<Utc> = row
        .try_get("occurred_at")
        .map_err(|e| map_sqlx_err("read audit_log.occurred_at", &e))?;

    Ok(AuditLogEntry {
        seq: row
            .try_get("seq")
            .map_err(|e| map_sqlx_err("read audit_log.seq", &e))?,
        event_id: row
            .try_get("event_id")
            .map_err(|e| map_sqlx_err("read audit_log.event_id", &e))?,
        occurred_at: truncate_to_micros(occurred_at),
        actor_user_id: row
            .try_get("actor_user_id")
            .map_err(|e| map_sqlx_err("read audit_log.actor_user_id", &e))?,
        actor_device_id: row
            .try_get("actor_device_id")
            .map_err(|e| map_sqlx_err("read audit_log.actor_device_id", &e))?,
        workspace_id: row
            .try_get("workspace_id")
            .map_err(|e| map_sqlx_err("read audit_log.workspace_id", &e))?,
        resource_id: row
            .try_get("resource_id")
            .map_err(|e| map_sqlx_err("read audit_log.resource_id", &e))?,
        action: row
            .try_get("action")
            .map_err(|e| map_sqlx_err("read audit_log.action", &e))?,
        decision: row
            .try_get("decision")
            .map_err(|e| map_sqlx_err("read audit_log.decision", &e))?,
        reason_code: row
            .try_get("reason_code")
            .map_err(|e| map_sqlx_err("read audit_log.reason_code", &e))?,
        metadata_json,
        prev_hash: bytes_to_array(&prev_vec, "prev_hash")?,
        entry_hash: bytes_to_array(&entry_vec, "entry_hash")?,
    })
}

const AUDIT_CHECKPOINT_SELECT_COLUMNS: &str = "\
    checkpoint_id, head_seq, head_entry_hash, prev_checkpoint_hash, checkpoint_hash, \
    signer_key_id, signature_algorithm, signature, pq_signature, \
    external_anchor_uri, external_anchor_receipt, captured_at";

fn parse_audit_checkpoint_row(
    row: &sqlx::postgres::PgRow,
) -> Result<AuditCheckpointRecord, ServerError> {
    let raw_id: i64 = row
        .try_get("checkpoint_id")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.checkpoint_id", &e))?;
    let checkpoint_id = pg_i64_to_u64(raw_id, "audit_log_checkpoints.checkpoint_id")?;
    let head_seq: i64 = row
        .try_get("head_seq")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.head_seq", &e))?;
    let head_entry_vec: Vec<u8> = row
        .try_get("head_entry_hash")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.head_entry_hash", &e))?;
    let prev_cp_vec: Vec<u8> = row
        .try_get("prev_checkpoint_hash")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.prev_checkpoint_hash", &e))?;
    let cp_hash_vec: Vec<u8> = row
        .try_get("checkpoint_hash")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.checkpoint_hash", &e))?;
    let signer_key_id: String = row
        .try_get("signer_key_id")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.signer_key_id", &e))?;
    let raw_alg: String = row
        .try_get("signature_algorithm")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.signature_algorithm", &e))?;
    let signature_algorithm = SigningAlgorithm::from_str_name(&raw_alg).map_err(|err| {
        ServerError::Internal(format!(
            "invalid audit_log_checkpoints.signature_algorithm `{raw_alg}`: {err}"
        ))
    })?;
    let sig_vec: Vec<u8> = row
        .try_get("signature")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.signature", &e))?;
    let pq_signature: Option<Vec<u8>> = row
        .try_get("pq_signature")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.pq_signature", &e))?;
    let external_anchor_uri: Option<String> = row
        .try_get("external_anchor_uri")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.external_anchor_uri", &e))?;
    let external_anchor_receipt: Option<String> = row
        .try_get("external_anchor_receipt")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.external_anchor_receipt", &e))?;
    let captured_at: DateTime<Utc> = row
        .try_get("captured_at")
        .map_err(|e| map_sqlx_err("read audit_log_checkpoints.captured_at", &e))?;

    Ok(AuditCheckpointRecord {
        checkpoint_id,
        head_seq,
        head_entry_hash: bytes_to_array(&head_entry_vec, "head_entry_hash")?,
        prev_checkpoint_hash: bytes_to_array(&prev_cp_vec, "prev_checkpoint_hash")?,
        checkpoint_hash: bytes_to_array(&cp_hash_vec, "checkpoint_hash")?,
        signer_key_id,
        signature_algorithm,
        signature: bytes_to_array(&sig_vec, "signature")?,
        pq_signature,
        external_anchor_uri,
        external_anchor_receipt,
        captured_at: truncate_to_micros(captured_at),
    })
}

fn serialize_abac_rule_json(rule: &AbacRule) -> Result<(String, Option<String>), ServerError> {
    let cond_json = serde_json::to_string(&rule.condition)
        .map_err(|e| ServerError::Internal(format!("serialize abac condition: {e}")))?;
    let caps_json = rule
        .capabilities
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ServerError::Internal(format!("serialize abac capabilities: {e}")))?;
    Ok((cond_json, caps_json))
}

#[allow(clippy::too_many_lines)]
#[async_trait]
impl PolicyStore for PostgresPolicyStore {
    async fn upsert_role_assignment(
        &self,
        assignment: WorkspaceRoleAssignment,
    ) -> Result<WorkspaceRoleAssignment, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin upsert_role_assignment tx", &e))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(&assignment.workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire workspace role advisory lock", &e))?;

        let resource_sentinel = role_scope_sentinel(assignment.resource_id.as_ref());
        let row = sqlx::query(
            "INSERT INTO workspace_roles \
             (workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (workspace_id, resource_id, user_id) DO UPDATE SET \
               role = EXCLUDED.role, \
               granted_by = EXCLUDED.granted_by, \
               granted_at = EXCLUDED.granted_at, \
               revoked_at = EXCLUDED.revoked_at \
             RETURNING workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at",
        )
        .bind(assignment.workspace_id.as_str())
        .bind(&resource_sentinel)
        .bind(assignment.user_id.as_str())
        .bind(assignment.role.as_db_str())
        .bind(assignment.granted_by.as_str())
        .bind(assignment.granted_at)
        .bind(assignment.revoked_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("upsert_role_assignment", &e))?;

        if !assignment.role.allows_action(PolicyAction::KeyUnwrapEdit)
            || assignment.revoked_at.is_some()
        {
            if let Some(ref res_id) = assignment.resource_id {
                pg_delete_edit_lease_for_resource_if_no_workspace_edit_role_tx(
                    &mut tx,
                    &assignment.workspace_id,
                    res_id,
                    &assignment.user_id,
                )
                .await?;
            } else {
                let target_users = [assignment.user_id.as_str().to_owned()];
                pg_delete_edit_leases_without_resource_edit_role_tx(
                    &mut tx,
                    &assignment.workspace_id,
                    &target_users,
                )
                .await?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit upsert_role_assignment tx", &e))?;
        parse_workspace_role_row(&row)
    }

    async fn assign_role_assignment_atomic(
        &self,
        req: AtomicRoleAssignmentRequest,
    ) -> Result<WorkspaceRoleAssignment, ServerError> {
        if req
            .assignment
            .resource_id
            .as_ref()
            .is_some_and(|res_id| is_workspace_manifest_resource_id(res_id.as_str()))
        {
            return Err(ServerError::BadRequest {
                code: "RESERVED_MANIFEST_RESOURCE_ID",
                message: "resource-scoped roles cannot be assigned to the workspace manifest; assign a workspace-level role instead".to_owned(),
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin assign_role_assignment_atomic tx", &e))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(&req.assignment.workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire workspace role advisory lock", &e))?;

        if req.assignment.resource_id.is_none() {
            let has_authority: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM workspace_authority_statements WHERE workspace_id = $1)",
            )
            .bind(req.assignment.workspace_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check workspace authority lockout", &e))?;
            if has_authority {
                return Err(ServerError::Conflict {
                    code: "SIGNED_AUTHORITY_REQUIRED",
                    message: "workspace has a signed authority chain; mutate workspace-level membership via POST /v1/workspaces/{workspace_id}/authority".to_owned(),
                });
            }
        }

        let resource_sentinel = role_scope_sentinel(req.assignment.resource_id.as_ref());

        if !req.actor_is_global_admin {
            let grantor_row = sqlx::query(
                "SELECT role FROM workspace_roles \
                 WHERE workspace_id = $1 AND resource_id = '' AND user_id = $2 AND revoked_at IS NULL",
            )
            .bind(req.assignment.workspace_id.as_str())
            .bind(req.assignment.granted_by.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check grantor workspace role", &e))?;

            let grantor_role = match grantor_row {
                Some(row) => {
                    let raw_role: String = row
                        .try_get("role")
                        .map_err(|e| map_sqlx_err("read grantor workspace_roles.role", &e))?;
                    Some(WorkspaceRole::from_db_str(&raw_role)?)
                }
                None => None,
            };

            let grantor_is_owner = match grantor_role {
                Some(WorkspaceRole::Owner) => true,
                Some(WorkspaceRole::Admin) => false,
                _ => return Err(ServerError::AdminRequired),
            };

            if !grantor_is_owner && req.assignment.role == WorkspaceRole::Owner {
                return Err(ServerError::PolicyDenied {
                    code: "INSUFFICIENT_ROLE_PRIVILEGE",
                    message:
                        "only workspace owners or global administrators may grant the owner role"
                            .to_owned(),
                });
            }

            if !grantor_is_owner {
                let target_is_owner_in_ws_or_scope: bool = sqlx::query_scalar(
                    "SELECT EXISTS ( \
                       SELECT 1 FROM workspace_roles \
                       WHERE workspace_id = $1 AND user_id = $2 \
                         AND (resource_id = '' OR resource_id = $3) \
                         AND role = 'owner' AND revoked_at IS NULL \
                     )",
                )
                .bind(req.assignment.workspace_id.as_str())
                .bind(req.assignment.user_id.as_str())
                .bind(&resource_sentinel)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check target owner role", &e))?;

                if target_is_owner_in_ws_or_scope {
                    return Err(ServerError::PolicyDenied {
                        code: "INSUFFICIENT_ROLE_PRIVILEGE",
                        message: "only workspace owners or global administrators may modify a workspace owner's role".to_owned(),
                    });
                }
            } else if req.assignment.resource_id.is_none()
                && req.assignment.role != WorkspaceRole::Owner
            {
                let target_is_ws_owner: bool = sqlx::query_scalar(
                    "SELECT EXISTS ( \
                       SELECT 1 FROM workspace_roles \
                       WHERE workspace_id = $1 AND resource_id = '' AND user_id = $2 \
                         AND role = 'owner' AND revoked_at IS NULL \
                     )",
                )
                .bind(req.assignment.workspace_id.as_str())
                .bind(req.assignment.user_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check target workspace owner role", &e))?;

                if target_is_ws_owner {
                    let active_owner_count: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM workspace_roles \
                         WHERE workspace_id = $1 AND resource_id = '' AND role = 'owner' AND revoked_at IS NULL",
                    )
                    .bind(req.assignment.workspace_id.as_str())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| map_sqlx_err("count active workspace owners", &e))?;

                    if active_owner_count <= 1 {
                        return Err(ServerError::Conflict {
                            code: "LAST_WORKSPACE_OWNER",
                            message: "cannot demote the last active owner of a workspace"
                                .to_owned(),
                        });
                    }
                }
            }
        }

        let row = sqlx::query(
            "INSERT INTO workspace_roles \
             (workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (workspace_id, resource_id, user_id) DO UPDATE SET \
               role = EXCLUDED.role, \
               granted_by = EXCLUDED.granted_by, \
               granted_at = EXCLUDED.granted_at, \
               revoked_at = EXCLUDED.revoked_at \
             RETURNING workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at",
        )
        .bind(req.assignment.workspace_id.as_str())
        .bind(&resource_sentinel)
        .bind(req.assignment.user_id.as_str())
        .bind(req.assignment.role.as_db_str())
        .bind(req.assignment.granted_by.as_str())
        .bind(req.assignment.granted_at)
        .bind(req.assignment.revoked_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("assign_role_assignment_atomic upsert", &e))?;

        if !req
            .assignment
            .role
            .allows_action(PolicyAction::KeyUnwrapEdit)
            || req.assignment.revoked_at.is_some()
        {
            if let Some(ref res_id) = req.assignment.resource_id {
                pg_delete_edit_lease_for_resource_if_no_workspace_edit_role_tx(
                    &mut tx,
                    &req.assignment.workspace_id,
                    res_id,
                    &req.assignment.user_id,
                )
                .await?;
            } else {
                let target_users = [req.assignment.user_id.as_str().to_owned()];
                pg_delete_edit_leases_without_resource_edit_role_tx(
                    &mut tx,
                    &req.assignment.workspace_id,
                    &target_users,
                )
                .await?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit assign_role_assignment_atomic tx", &e))?;
        parse_workspace_role_row(&row)
    }

    async fn list_role_assignments(
        &self,
        workspace_id: &WorkspaceId,
        include_revoked: bool,
    ) -> Result<Vec<WorkspaceRoleAssignment>, ServerError> {
        let rows = sqlx::query(
            "SELECT workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at \
             FROM workspace_roles \
             WHERE workspace_id = $1 AND ($2 OR revoked_at IS NULL) \
             ORDER BY workspace_id ASC, resource_id ASC, user_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(include_revoked)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_role_assignments", &e))?;

        rows.iter().map(parse_workspace_role_row).collect()
    }

    async fn list_user_role_assignments(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
    ) -> Result<Vec<WorkspaceRoleAssignment>, ServerError> {
        let rows = sqlx::query(
            "SELECT workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at \
             FROM workspace_roles \
             WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL \
             ORDER BY resource_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(user_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_user_role_assignments", &e))?;

        rows.iter().map(parse_workspace_role_row).collect()
    }

    async fn revoke_role_assignment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError> {
        if resource_id.is_none() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_sqlx_err("begin revoke_role_assignment tx", &e))?;

            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(workspace_role_lock_key(workspace_id))
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("acquire workspace role advisory lock", &e))?;

            let rows = sqlx::query(
                "UPDATE workspace_roles SET revoked_at = $3 \
                 WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL \
                 RETURNING resource_id",
            )
            .bind(workspace_id.as_str())
            .bind(user_id.as_str())
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke_role_assignment", &e))?;

            let affected = rows.len() as u64;
            let mut revoked_workspace_level = false;
            for row in &rows {
                let res_id: String = row
                    .try_get("resource_id")
                    .map_err(|e| map_sqlx_err("read revoked workspace_roles.resource_id", &e))?;
                if res_id.is_empty() {
                    revoked_workspace_level = true;
                }
            }

            if revoked_workspace_level {
                let ws_ids = [workspace_id.as_str().to_owned()];
                pg_lock_workspace_manifests_for_update_tx(&mut tx, &ws_ids).await?;
                pg_mark_workspace_manifests_stale_tx(
                    &mut tx,
                    &ws_ids,
                    WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                    now,
                )
                .await?;
            }
            if affected > 0 {
                pg_delete_edit_leases_for_user_in_workspace_tx(&mut tx, workspace_id, user_id)
                    .await?;
            }

            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit revoke_role_assignment tx", &e))?;
            return Ok(affected > 0);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin revoke_role_assignment resource tx", &e))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire workspace role advisory lock", &e))?;

        let resource_sentinel = role_scope_sentinel(resource_id);
        let affected = sqlx::query(
            "UPDATE workspace_roles SET revoked_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 AND user_id = $3 AND revoked_at IS NULL",
        )
        .bind(workspace_id.as_str())
        .bind(&resource_sentinel)
        .bind(user_id.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke_role_assignment", &e))?
        .rows_affected();

        if affected > 0
            && let Some(res_id) = resource_id
        {
            pg_delete_edit_lease_for_resource_if_no_workspace_edit_role_tx(
                &mut tx,
                workspace_id,
                res_id,
                user_id,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit revoke_role_assignment resource tx", &e))?;
        Ok(affected > 0)
    }

    async fn revoke_workspace_level_role_only(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin revoke_workspace_level_role_only tx", &e))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire workspace role advisory lock", &e))?;

        let resource_sentinel = role_scope_sentinel(None);
        let affected = sqlx::query(
            "UPDATE workspace_roles SET revoked_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 AND user_id = $3 AND revoked_at IS NULL",
        )
        .bind(workspace_id.as_str())
        .bind(&resource_sentinel)
        .bind(user_id.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke_workspace_level_role_only", &e))?
        .rows_affected();

        if affected > 0 {
            let ws_ids = [workspace_id.as_str().to_owned()];
            pg_lock_workspace_manifests_for_update_tx(&mut tx, &ws_ids).await?;
            pg_mark_workspace_manifests_stale_tx(
                &mut tx,
                &ws_ids,
                WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                now,
            )
            .await?;
            let target_users = [user_id.as_str().to_owned()];
            pg_delete_edit_leases_without_resource_edit_role_tx(
                &mut tx,
                workspace_id,
                &target_users,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit revoke_workspace_level_role_only tx", &e))?;
        Ok(affected > 0)
    }

    async fn revoke_role_assignment_atomic_with_envelope_count(
        &self,
        req: AtomicRoleRevocationRequest,
    ) -> Result<AtomicRoleRevocationOutcome, ServerError> {
        if req.workspace_only && req.resource_id.is_some() {
            return Err(ServerError::BadRequest {
                code: "INVALID_REVOKE_SCOPE",
                message: "workspace_only revocation cannot be combined with resource_id".to_owned(),
            });
        }
        if req
            .resource_id
            .as_ref()
            .is_some_and(|res_id| is_workspace_manifest_resource_id(res_id.as_str()))
        {
            return Err(ServerError::BadRequest {
                code: "RESERVED_MANIFEST_RESOURCE_ID",
                message: "resource-scoped roles cannot target the workspace manifest; revoke the workspace-level role instead".to_owned(),
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin revoke_role_assignment_atomic tx", &e))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(&req.workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire workspace role advisory lock", &e))?;

        if req.resource_id.is_none() {
            let has_authority: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM workspace_authority_statements WHERE workspace_id = $1)",
            )
            .bind(req.workspace_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check workspace authority lockout", &e))?;
            if has_authority {
                return Err(ServerError::Conflict {
                    code: "SIGNED_AUTHORITY_REQUIRED",
                    message: "workspace has a signed authority chain; mutate workspace-level membership via POST /v1/workspaces/{workspace_id}/authority".to_owned(),
                });
            }
        }

        if !req.actor_is_global_admin {
            let grantor_row = sqlx::query(
                "SELECT role FROM workspace_roles \
                 WHERE workspace_id = $1 AND resource_id = '' AND user_id = $2 AND revoked_at IS NULL",
            )
            .bind(req.workspace_id.as_str())
            .bind(req.actor_user_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check grantor workspace role", &e))?;

            let grantor_role = match grantor_row {
                Some(row) => {
                    let raw_role: String = row
                        .try_get("role")
                        .map_err(|e| map_sqlx_err("read grantor workspace_roles.role", &e))?;
                    Some(WorkspaceRole::from_db_str(&raw_role)?)
                }
                None => None,
            };

            let grantor_is_owner = match grantor_role {
                Some(WorkspaceRole::Owner) => true,
                Some(WorkspaceRole::Admin) => false,
                _ => return Err(ServerError::AdminRequired),
            };

            if req.resource_id.is_none() {
                let target_ws_is_owner: bool = sqlx::query_scalar(
                    "SELECT EXISTS ( \
                       SELECT 1 FROM workspace_roles \
                       WHERE workspace_id = $1 AND resource_id = '' AND user_id = $2 \
                         AND role = 'owner' AND revoked_at IS NULL \
                     )",
                )
                .bind(req.workspace_id.as_str())
                .bind(req.target_user_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check target workspace owner role", &e))?;

                if target_ws_is_owner {
                    if !grantor_is_owner {
                        return Err(ServerError::PolicyDenied {
                            code: "INSUFFICIENT_ROLE_PRIVILEGE",
                            message: "only workspace owners or global administrators may revoke a workspace owner".to_owned(),
                        });
                    }
                    let active_owner_count: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM workspace_roles \
                         WHERE workspace_id = $1 AND resource_id = '' AND role = 'owner' AND revoked_at IS NULL",
                    )
                    .bind(req.workspace_id.as_str())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| map_sqlx_err("count active workspace owners", &e))?;

                    if active_owner_count <= 1 {
                        return Err(ServerError::Conflict {
                            code: "LAST_WORKSPACE_OWNER",
                            message: "cannot revoke the last active owner of a workspace"
                                .to_owned(),
                        });
                    }
                }

                if !grantor_is_owner && !req.workspace_only {
                    let target_has_any_owner_binding: bool = sqlx::query_scalar(
                        "SELECT EXISTS ( \
                           SELECT 1 FROM workspace_roles \
                           WHERE workspace_id = $1 AND user_id = $2 \
                             AND role = 'owner' AND revoked_at IS NULL \
                         )",
                    )
                    .bind(req.workspace_id.as_str())
                    .bind(req.target_user_id.as_str())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| map_sqlx_err("check target owner bindings", &e))?;

                    if target_has_any_owner_binding {
                        return Err(ServerError::PolicyDenied {
                            code: "INSUFFICIENT_ROLE_PRIVILEGE",
                            message: "only workspace owners or global administrators may revoke a workspace owner".to_owned(),
                        });
                    }
                }
            } else if !grantor_is_owner {
                let resource_sentinel = role_scope_sentinel(req.resource_id.as_ref());
                let target_is_owner_in_ws_or_scope: bool = sqlx::query_scalar(
                    "SELECT EXISTS ( \
                       SELECT 1 FROM workspace_roles \
                       WHERE workspace_id = $1 AND user_id = $2 \
                         AND (resource_id = '' OR resource_id = $3) \
                         AND role = 'owner' AND revoked_at IS NULL \
                     )",
                )
                .bind(req.workspace_id.as_str())
                .bind(req.target_user_id.as_str())
                .bind(&resource_sentinel)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check target owner role", &e))?;

                if target_is_owner_in_ws_or_scope {
                    return Err(ServerError::PolicyDenied {
                        code: "INSUFFICIENT_ROLE_PRIVILEGE",
                        message: "only workspace owners or global administrators may revoke a workspace owner".to_owned(),
                    });
                }
            }
        }

        let (affected, revoked_workspace_level) = if req.workspace_only {
            let resource_sentinel = role_scope_sentinel(None);
            let rows_affected = sqlx::query(
                "UPDATE workspace_roles SET revoked_at = $4 \
                 WHERE workspace_id = $1 AND resource_id = $2 AND user_id = $3 AND revoked_at IS NULL",
            )
            .bind(req.workspace_id.as_str())
            .bind(&resource_sentinel)
            .bind(req.target_user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke_role_assignment_atomic workspace_only", &e))?
            .rows_affected();
            (rows_affected, rows_affected > 0)
        } else if req.resource_id.is_none() {
            let rows = sqlx::query(
                "UPDATE workspace_roles SET revoked_at = $3 \
                 WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL \
                 RETURNING resource_id",
            )
            .bind(req.workspace_id.as_str())
            .bind(req.target_user_id.as_str())
            .bind(req.now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke_role_assignment_atomic cascade", &e))?;
            let mut revoked_ws_level = false;
            for row in &rows {
                let res_id: String = row
                    .try_get("resource_id")
                    .map_err(|e| map_sqlx_err("read revoked workspace_roles.resource_id", &e))?;
                if res_id.is_empty() {
                    revoked_ws_level = true;
                }
            }
            (rows.len() as u64, revoked_ws_level)
        } else {
            let resource_sentinel = role_scope_sentinel(req.resource_id.as_ref());
            let rows_affected = sqlx::query(
                "UPDATE workspace_roles SET revoked_at = $4 \
                 WHERE workspace_id = $1 AND resource_id = $2 AND user_id = $3 AND revoked_at IS NULL",
            )
            .bind(req.workspace_id.as_str())
            .bind(&resource_sentinel)
            .bind(req.target_user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke_role_assignment_atomic resource", &e))?
            .rows_affected();
            (rows_affected, false)
        };

        // ADR-005 §3.4.1: Level 1 (workspace_role_lock) -> Level 2 (manifest FOR UPDATE)
        // -> Level 5 (wrapped_key_envelopes ORDER BY envelope_id ASC FOR UPDATE).
        // Atomically revoke active manifest envelopes for the departed member and mark the
        // workspace manifest stale iff a workspace-level (`resource_id = ''`) role row was
        // actually revoked.
        let mut revoked_manifest_envelopes = 0u64;
        if revoked_workspace_level {
            let ws_ids = [req.workspace_id.as_str().to_owned()];
            pg_lock_workspace_manifests_for_update_tx(&mut tx, &ws_ids).await?;
            revoked_manifest_envelopes = sqlx::query(
                "WITH locked AS MATERIALIZED ( \
                     SELECT envelope_id FROM wrapped_key_envelopes \
                     WHERE workspace_id = $1 \
                       AND resource_id IN ($2, $3) \
                       AND recipient_user_id = $4 \
                       AND status = 'active' \
                     ORDER BY envelope_id ASC \
                     FOR UPDATE \
                 ) \
                 UPDATE wrapped_key_envelopes e \
                 SET status = 'revoked', revoked_at = $5 \
                 FROM locked \
                 WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
            )
            .bind(req.workspace_id.as_str())
            .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(req.target_user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke removed member manifest envelopes", &e))?
            .rows_affected();
            pg_mark_workspace_manifests_stale_tx(
                &mut tx,
                &ws_ids,
                WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                req.now,
            )
            .await?;
        }

        if affected > 0 {
            if req.workspace_only {
                let target_users = [req.target_user_id.as_str().to_owned()];
                pg_delete_edit_leases_without_resource_edit_role_tx(
                    &mut tx,
                    &req.workspace_id,
                    &target_users,
                )
                .await?;
            } else if let Some(ref res_id) = req.resource_id {
                pg_delete_edit_lease_for_resource_if_no_workspace_edit_role_tx(
                    &mut tx,
                    &req.workspace_id,
                    res_id,
                    &req.target_user_id,
                )
                .await?;
            } else {
                pg_delete_edit_leases_for_user_in_workspace_tx(
                    &mut tx,
                    &req.workspace_id,
                    &req.target_user_id,
                )
                .await?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit revoke_role_assignment_atomic tx", &e))?;
        Ok(AtomicRoleRevocationOutcome {
            revoked: affected > 0,
            revoked_manifest_envelopes,
        })
    }

    async fn create_abac_rule(&self, rule: AbacRule) -> Result<AbacRule, ServerError> {
        rule.validate()?;
        let (cond_json, caps_json) = serialize_abac_rule_json(&rule)?;
        let row = sqlx::query(
            "INSERT INTO abac_policies \
             (rule_id, workspace_id, resource_id, effect, priority, conditions_json, \
              capabilities_json, enabled, created_by, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11) \
             RETURNING rule_id, workspace_id, resource_id, effect, priority, \
                       conditions_json::text AS conditions_json, \
                       capabilities_json::text AS capabilities_json, \
                       enabled, created_by, created_at, updated_at",
        )
        .bind(rule.rule_id)
        .bind(rule.workspace_id.as_str())
        .bind(rule.resource_id.as_ref().map(ResourceId::as_str))
        .bind(rule.effect.as_db_str())
        .bind(rule.priority)
        .bind(&cond_json)
        .bind(caps_json.as_deref())
        .bind(rule.enabled)
        .bind(rule.created_by.as_str())
        .bind(rule.created_at)
        .bind(rule.updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ServerError::Conflict {
                    code: "RULE_ALREADY_EXISTS",
                    message: "an ABAC policy rule with this rule_id already exists".to_owned(),
                }
            } else {
                map_sqlx_err("create_abac_rule", &err)
            }
        })?;

        parse_abac_rule_row(&row)
    }

    async fn update_abac_rule(&self, rule: AbacRule) -> Result<AbacRule, ServerError> {
        rule.validate()?;
        let (cond_json, caps_json) = serialize_abac_rule_json(&rule)?;
        let row = sqlx::query(
            "UPDATE abac_policies \
             SET resource_id = $3, effect = $4, priority = $5, conditions_json = $6::jsonb, \
                 capabilities_json = $7::jsonb, enabled = $8, updated_at = $9 \
             WHERE workspace_id = $1 AND rule_id = $2 \
             RETURNING rule_id, workspace_id, resource_id, effect, priority, \
                       conditions_json::text AS conditions_json, \
                       capabilities_json::text AS capabilities_json, \
                       enabled, created_by, created_at, updated_at",
        )
        .bind(rule.workspace_id.as_str())
        .bind(rule.rule_id)
        .bind(rule.resource_id.as_ref().map(ResourceId::as_str))
        .bind(rule.effect.as_db_str())
        .bind(rule.priority)
        .bind(&cond_json)
        .bind(caps_json.as_deref())
        .bind(rule.enabled)
        .bind(rule.updated_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("update_abac_rule", &e))?
        .ok_or_else(|| ServerError::NotFound("ABAC rule not found".to_owned()))?;

        parse_abac_rule_row(&row)
    }

    async fn find_abac_rule(
        &self,
        workspace_id: &WorkspaceId,
        rule_id: Uuid,
    ) -> Result<Option<AbacRule>, ServerError> {
        let row = sqlx::query(
            "SELECT rule_id, workspace_id, resource_id, effect, priority, \
                    conditions_json::text AS conditions_json, \
                    capabilities_json::text AS capabilities_json, \
                    enabled, created_by, created_at, updated_at \
             FROM abac_policies WHERE workspace_id = $1 AND rule_id = $2",
        )
        .bind(workspace_id.as_str())
        .bind(rule_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_abac_rule", &e))?;

        row.as_ref().map(parse_abac_rule_row).transpose()
    }

    async fn list_abac_rules(
        &self,
        workspace_id: &WorkspaceId,
        include_disabled: bool,
    ) -> Result<Vec<AbacRule>, ServerError> {
        let rows = sqlx::query(
            "SELECT rule_id, workspace_id, resource_id, effect, priority, \
                    conditions_json::text AS conditions_json, \
                    capabilities_json::text AS capabilities_json, \
                    enabled, created_by, created_at, updated_at \
             FROM abac_policies \
             WHERE workspace_id = $1 AND ($2 OR enabled = TRUE) \
             ORDER BY priority DESC, rule_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(include_disabled)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_abac_rules", &e))?;

        rows.iter().map(parse_abac_rule_row).collect()
    }

    async fn delete_abac_rule(
        &self,
        workspace_id: &WorkspaceId,
        rule_id: Uuid,
    ) -> Result<bool, ServerError> {
        let affected =
            sqlx::query("DELETE FROM abac_policies WHERE workspace_id = $1 AND rule_id = $2")
                .bind(workspace_id.as_str())
                .bind(rule_id)
                .execute(&self.pool)
                .await
                .map_err(|e| map_sqlx_err("delete_abac_rule", &e))?
                .rows_affected();
        Ok(affected > 0)
    }

    async fn replace_workspace_abac_rules(
        &self,
        workspace_id: &WorkspaceId,
        rules: Vec<AbacRule>,
    ) -> Result<Vec<AbacRule>, ServerError> {
        for rule in &rules {
            if rule.workspace_id != *workspace_id {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_MISMATCH",
                    message: "all ABAC rules must belong to the target workspace".to_owned(),
                });
            }
            rule.validate()?;
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin replace_workspace_abac_rules tx", &e))?;

        sqlx::query("DELETE FROM abac_policies WHERE workspace_id = $1")
            .bind(workspace_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("clear workspace abac_policies", &e))?;

        let mut inserted = Vec::with_capacity(rules.len());
        for rule in rules {
            let (cond_json, caps_json) = serialize_abac_rule_json(&rule)?;
            let row = sqlx::query(
                "INSERT INTO abac_policies \
                 (rule_id, workspace_id, resource_id, effect, priority, conditions_json, \
                  capabilities_json, enabled, created_by, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11) \
                 RETURNING rule_id, workspace_id, resource_id, effect, priority, \
                           conditions_json::text AS conditions_json, \
                           capabilities_json::text AS capabilities_json, \
                           enabled, created_by, created_at, updated_at",
            )
            .bind(rule.rule_id)
            .bind(rule.workspace_id.as_str())
            .bind(rule.resource_id.as_ref().map(ResourceId::as_str))
            .bind(rule.effect.as_db_str())
            .bind(rule.priority)
            .bind(&cond_json)
            .bind(caps_json.as_deref())
            .bind(rule.enabled)
            .bind(rule.created_by.as_str())
            .bind(rule.created_at)
            .bind(rule.updated_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| {
                if is_unique_violation(&err) {
                    ServerError::Conflict {
                        code: "RULE_ALREADY_EXISTS",
                        message: "rule_id already exists".to_owned(),
                    }
                } else {
                    map_sqlx_err("insert replacement abac_rule", &err)
                }
            })?;
            inserted.push(parse_abac_rule_row(&row)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit replace_workspace_abac_rules tx", &e))?;
        sort_rules_deterministically(&mut inserted);
        Ok(inserted)
    }

    async fn has_workspace_authority(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<bool, ServerError> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM workspace_authority_statements WHERE workspace_id = $1)",
        )
        .bind(workspace_id.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("has_workspace_authority", &e))?;
        Ok(exists)
    }

    async fn list_workspace_authority_statements(
        &self,
        workspace_id: &WorkspaceId,
        since_authority_seq: Option<u64>,
    ) -> Result<Vec<WorkspaceAuthorityStatementRecord>, ServerError> {
        let since_i64 = u64_to_pg_i64(since_authority_seq.unwrap_or(0), "since_authority_seq")?;
        let rows = sqlx::query(
            "SELECT workspace_id, authority_seq, genesis_wk_version, prev_hash, \
                    authority_statement_hash, signer_user_id, canonical_payload, \
                    signature_algorithm, signature, pq_signature, issued_at, recorded_at \
             FROM workspace_authority_statements \
             WHERE workspace_id = $1 AND authority_seq > $2 \
             ORDER BY authority_seq ASC",
        )
        .bind(workspace_id.as_str())
        .bind(since_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_workspace_authority_statements", &e))?;

        rows.iter()
            .map(parse_workspace_authority_statement_row)
            .collect()
    }

    async fn append_workspace_authority_statement(
        &self,
        req: AppendWorkspaceAuthorityRequest,
    ) -> Result<AppendWorkspaceAuthorityResult, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin append_workspace_authority_statement tx", &e))?;

        // ADR-005 §3.4.1 Level 1: Serialize workspace role & authority mutations.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(&req.workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                map_sqlx_err(
                    "acquire workspace role advisory lock for authority append",
                    &e,
                )
            })?;

        // ADR-005 §3.4.1 Level 2: Lock workspace manifest FOR UPDATE (strictly before L3b/L5).
        let ws_ids = [req.workspace_id.as_str().to_owned()];
        pg_lock_workspace_manifests_for_update_tx(&mut tx, &ws_ids).await?;

        // ADR-005 §3.4.1 Level 3b: Lock caller + all member accounts in `user_id ASC` order FOR SHARE.
        let mut account_lock_set = BTreeSet::new();
        account_lock_set.insert(req.caller_user_id.as_str().to_owned());
        for member in &req.statement.members {
            account_lock_set.insert(member.user_id.clone());
        }
        let account_lock_ids: Vec<String> = account_lock_set.into_iter().collect();
        let account_rows = sqlx::query(
            "SELECT user_id, status FROM accounts \
             WHERE user_id = ANY($1) \
             ORDER BY user_id ASC \
             FOR SHARE",
        )
        .bind(&account_lock_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock accounts FOR SHARE for authority append", &e))?;

        let mut account_statuses: HashMap<String, AccountStatus> =
            HashMap::with_capacity(account_rows.len());
        for row in account_rows {
            let uid: String = row
                .try_get("user_id")
                .map_err(|e| map_sqlx_err("read locked account user_id", &e))?;
            let raw_status: String = row
                .try_get("status")
                .map_err(|e| map_sqlx_err("read locked account status", &e))?;
            account_statuses.insert(uid, AccountStatus::from_db_str(&raw_status)?);
        }
        let caller_status = account_statuses
            .get(req.caller_user_id.as_str())
            .copied()
            .ok_or_else(|| ServerError::NotFound("caller account not found".to_owned()))?;
        if caller_status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: caller_status,
            });
        }

        let prev_row = sqlx::query(
            "SELECT workspace_id, authority_seq, genesis_wk_version, prev_hash, \
                    authority_statement_hash, signer_user_id, canonical_payload, \
                    signature_algorithm, signature, pq_signature, issued_at, recorded_at \
             FROM workspace_authority_statements \
             WHERE workspace_id = $1 \
             ORDER BY authority_seq DESC \
             LIMIT 1",
        )
        .bind(req.workspace_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("fetch latest workspace_authority_statement", &e))?;

        let prev_stmt = match prev_row.as_ref() {
            Some(row) => Some(parse_workspace_authority_statement_row(row)?.to_statement()?),
            None => None,
        };

        if prev_stmt.is_none() && req.statement.authority_seq != 1 {
            return Err(ServerError::Conflict {
                code: "AUTHORITY_SEQUENCE_CONFLICT",
                message: format!(
                    "expected genesis authority_seq 1, got {}",
                    req.statement.authority_seq
                ),
            });
        }

        // Verify caller's active registered root identity matches `signer_root_pk` for ALL
        // authority_seq >= 1 (plain non-locking SELECT under L1 + L3b accounts FOR SHARE; zero deadlock risk).
        let caller_root_row = sqlx::query(
            "SELECT root_signing_pk_ed25519 FROM account_root_identities WHERE user_id = $1",
        )
        .bind(req.caller_user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("fetch caller account_root_identities", &e))?
        .ok_or_else(|| ServerError::NotFoundCoded {
            code: "ROOT_IDENTITY_NOT_FOUND",
            message:
                "caller must register a root signing identity before updating workspace authority"
                    .to_owned(),
        })?;
        let caller_root_pk_vec: Vec<u8> = caller_root_row
            .try_get("root_signing_pk_ed25519")
            .map_err(|e| map_sqlx_err("read caller root_signing_pk_ed25519", &e))?;
        let caller_root_pk = pg_bytes_to_array::<ED25519_PUBLIC_KEY_LEN>(
            &caller_root_pk_vec,
            "root_signing_pk_ed25519",
        )?;
        if !ct_eq_slice(&caller_root_pk, &req.statement.signer_root_pk) {
            return Err(ServerError::BadRequest {
                code: "WORKSPACE_AUTHORITY_INVALID",
                message: "signer_root_pk does not match caller's active registered root identity"
                    .to_owned(),
            });
        }

        if prev_stmt.is_none() {
            // H-1: Anti-hijack & cross-user enumeration guard on genesis `authority_seq == 1`.
            let caller_is_existing_owner: bool = sqlx::query_scalar(
                "SELECT EXISTS ( \
                   SELECT 1 FROM workspace_roles \
                   WHERE workspace_id = $1 AND resource_id = '' AND user_id = $2 \
                     AND role = 'owner' AND revoked_at IS NULL \
                 )",
            )
            .bind(req.workspace_id.as_str())
            .bind(req.caller_user_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                map_sqlx_err("check existing workspace owner for genesis authority", &e)
            })?;
            if !caller_is_existing_owner {
                let has_existing_workspace_state: bool = sqlx::query_scalar(
                    "SELECT \
                       EXISTS (SELECT 1 FROM workspace_roles WHERE workspace_id = $1) \
                       OR EXISTS (SELECT 1 FROM abac_policies WHERE workspace_id = $1) \
                       OR EXISTS (SELECT 1 FROM opaque_resources WHERE workspace_id = $1)",
                )
                .bind(req.workspace_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err(
                        "check pre-existing workspace state for genesis authority",
                        &e,
                    )
                })?;
                if has_existing_workspace_state {
                    return Err(ServerError::Forbidden(
                        "only an existing active workspace owner may initialize genesis workspace authority on a pre-existing workspace"
                            .to_owned(),
                    ));
                }
                if req.statement.members.len() != 1
                    || req.statement.members[0].user_id != req.caller_user_id.as_str()
                    || authority_role_to_workspace_role(req.statement.members[0].role)
                        != WorkspaceRole::Owner
                {
                    return Err(ServerError::Forbidden(
                        "brand-new self-service genesis workspace authority may only list the caller as Owner; add additional members in a subsequent authority_seq"
                            .to_owned(),
                    ));
                }
            }

            let has_prior_commitments: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM workspace_wkek_epoch_commitments WHERE workspace_id = $1)",
            )
            .bind(req.workspace_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check prior wkek commitments", &e))?;
            if has_prior_commitments {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_AUTHORITY_INVALID",
                    message: "workspace already has WKEK epoch commitments".to_owned(),
                });
            }

            let manifest_ver_row = sqlx::query(
                "SELECT current_key_version FROM opaque_resources \
                 WHERE workspace_id = $1 AND resource_id IN ($2, $3) \
                 ORDER BY CASE WHEN resource_id = $2 THEN 0 ELSE 1 END \
                 LIMIT 1",
            )
            .bind(req.workspace_id.as_str())
            .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                map_sqlx_err(
                    "fetch manifest current_key_version for genesis authority",
                    &e,
                )
            })?;

            let expected_genesis_wk_version = match manifest_ver_row {
                Some(row) => {
                    let current_ver = pg_i32_to_u32(
                        row.try_get("current_key_version")
                            .map_err(|e| map_sqlx_err("read manifest current_key_version", &e))?,
                        "current_key_version",
                    )?;
                    current_ver
                        .checked_add(1)
                        .ok_or_else(|| ServerError::BadRequest {
                            code: "WORKSPACE_AUTHORITY_INVALID",
                            message: "workspace manifest key_version overflow".to_owned(),
                        })?
                }
                None => 1,
            };
            if req.statement.genesis_wk_version != expected_genesis_wk_version {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_AUTHORITY_INVALID",
                    message: format!(
                        "expected genesis_wk_version {expected_genesis_wk_version}, got {}",
                        req.statement.genesis_wk_version
                    ),
                });
            }
        }

        let computed_hash =
            verify_workspace_authority_transition(prev_stmt.as_ref(), &req.statement)
                .map_err(map_authority_crypto_err)?;
        if !ct_eq_32(&computed_hash, &req.statement_hash) {
            return Err(ServerError::Internal(
                "workspace authority statement hash mismatch".to_owned(),
            ));
        }

        // H-1: Validate non-caller members atomically with uniform 400 WORKSPACE_AUTHORITY_INVALID
        // (plain non-locking SELECT under L1 + L3b accounts FOR SHARE; no 404 oracle, no dummy RPK).
        let prev_member_pks: HashMap<&str, &[u8]> = prev_stmt
            .as_ref()
            .map(|p| {
                p.members
                    .iter()
                    .map(|m| (m.user_id.as_str(), m.member_root_pk.as_slice()))
                    .collect()
            })
            .unwrap_or_default();
        let non_caller_check_ids: Vec<String> = req
            .statement
            .members
            .iter()
            .filter(|m| {
                m.user_id != req.caller_user_id.as_str()
                    && prev_member_pks
                        .get(m.user_id.as_str())
                        .is_none_or(|prev_pk| !ct_eq_slice(prev_pk, &m.member_root_pk))
            })
            .map(|m| m.user_id.clone())
            .collect();
        let mut member_root_pks: HashMap<String, [u8; ED25519_PUBLIC_KEY_LEN]> = HashMap::new();
        if !non_caller_check_ids.is_empty() {
            let root_rows = sqlx::query(
                "SELECT user_id, root_signing_pk_ed25519 \
                 FROM account_root_identities \
                 WHERE user_id = ANY($1)",
            )
            .bind(&non_caller_check_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("fetch member account_root_identities", &e))?;
            for row in root_rows {
                let uid: String = row
                    .try_get("user_id")
                    .map_err(|e| map_sqlx_err("read member root user_id", &e))?;
                let pk_vec: Vec<u8> = row
                    .try_get("root_signing_pk_ed25519")
                    .map_err(|e| map_sqlx_err("read member root_signing_pk_ed25519", &e))?;
                let pk = pg_bytes_to_array::<ED25519_PUBLIC_KEY_LEN>(
                    &pk_vec,
                    "root_signing_pk_ed25519",
                )?;
                member_root_pks.insert(uid, pk);
            }
        }
        for member in &req.statement.members {
            if member.user_id == req.caller_user_id.as_str() {
                continue;
            }
            let is_new_or_rpk_changed = prev_member_pks
                .get(member.user_id.as_str())
                .is_none_or(|prev_pk| !ct_eq_slice(prev_pk, &member.member_root_pk));
            let acct_status = account_statuses.get(member.user_id.as_str()).copied();
            if is_new_or_rpk_changed {
                let is_active = acct_status == Some(AccountStatus::Active);
                let rpk_matches = member_root_pks
                    .get(member.user_id.as_str())
                    .is_some_and(|root_pk| ct_eq_slice(root_pk, &member.member_root_pk));
                if !is_active || !rpk_matches {
                    return Err(ServerError::BadRequest {
                        code: "WORKSPACE_AUTHORITY_INVALID",
                        message: "one or more workspace authority members are invalid or do not match an active registered root identity"
                            .to_owned(),
                    });
                }
            } else if acct_status.is_none() {
                return Err(ServerError::BadRequest {
                    code: "WORKSPACE_AUTHORITY_INVALID",
                    message: "one or more workspace authority members are invalid or do not match an active registered root identity"
                        .to_owned(),
                });
            }
        }

        let issued_at = DateTime::from_timestamp(req.statement.issued_at, 0).ok_or_else(|| {
            ServerError::BadRequest {
                code: "WORKSPACE_AUTHORITY_INVALID",
                message: "issued_at timestamp out of range".to_owned(),
            }
        })?;
        let seq_i64 = u64_to_pg_i64(req.statement.authority_seq, "authority_seq")?;
        let genesis_wk_i32 = u32_to_pg_i32(req.statement.genesis_wk_version, "genesis_wk_version")?;
        let sig_bytes = *req.statement.signature.as_bytes();

        let inserted_row = sqlx::query(
            "INSERT INTO workspace_authority_statements \
             (workspace_id, authority_seq, genesis_wk_version, prev_hash, \
              authority_statement_hash, signer_user_id, canonical_payload, \
              signature_algorithm, signature, pq_signature, issued_at, recorded_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             RETURNING workspace_id, authority_seq, genesis_wk_version, prev_hash, \
                       authority_statement_hash, signer_user_id, canonical_payload, \
                       signature_algorithm, signature, pq_signature, issued_at, recorded_at",
        )
        .bind(req.workspace_id.as_str())
        .bind(seq_i64)
        .bind(genesis_wk_i32)
        .bind(req.statement.prev_hash.as_slice())
        .bind(req.statement_hash.as_slice())
        .bind(req.caller_user_id.as_str())
        .bind(&req.canonical_payload)
        .bind(req.statement.signature_algorithm.as_str())
        .bind(sig_bytes.as_slice())
        .bind(req.statement.pq_signature.as_deref())
        .bind(issued_at)
        .bind(req.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ServerError::Conflict {
                    code: "AUTHORITY_SEQUENCE_CONFLICT",
                    message: "workspace authority sequence or statement hash already exists"
                        .to_owned(),
                }
            } else {
                map_sqlx_err("insert workspace_authority_statements", &err)
            }
        })?;
        let record = parse_workspace_authority_statement_row(&inserted_row)?;

        // Sync active workspace-level `workspace_roles` (`resource_id = ''`) atomically, and
        // full-cascade revoke ALL active resource-scoped roles for removed members (H-2).
        let new_member_ids: Vec<String> = req
            .statement
            .members
            .iter()
            .map(|m| m.user_id.clone())
            .collect();
        let removed_rows = sqlx::query(
            "UPDATE workspace_roles \
             SET revoked_at = $3 \
             WHERE workspace_id = $1 AND resource_id = '' AND revoked_at IS NULL \
               AND NOT (user_id = ANY($2)) \
             RETURNING user_id",
        )
        .bind(req.workspace_id.as_str())
        .bind(&new_member_ids)
        .bind(req.now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke removed workspace_roles", &e))?;

        let mut removed_user_id_strings: BTreeSet<String> = BTreeSet::new();
        for row in removed_rows {
            let uid: String = row
                .try_get("user_id")
                .map_err(|e| map_sqlx_err("read removed user_id", &e))?;
            removed_user_id_strings.insert(uid);
        }
        if !removed_user_id_strings.is_empty() {
            let removed_vec: Vec<String> = removed_user_id_strings.iter().cloned().collect();
            sqlx::query(
                "UPDATE workspace_roles \
                 SET revoked_at = $3 \
                 WHERE workspace_id = $1 AND user_id = ANY($2) AND revoked_at IS NULL",
            )
            .bind(req.workspace_id.as_str())
            .bind(&removed_vec)
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("cascade revoke resource-scoped workspace_roles", &e))?;
        }

        for member in &req.statement.members {
            let role = authority_role_to_workspace_role(member.role);
            sqlx::query(
                "INSERT INTO workspace_roles \
                 (workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at) \
                 VALUES ($1, '', $2, $3, $4, $5, NULL) \
                 ON CONFLICT (workspace_id, resource_id, user_id) DO UPDATE SET \
                   role = EXCLUDED.role, \
                   granted_by = EXCLUDED.granted_by, \
                   granted_at = EXCLUDED.granted_at, \
                   revoked_at = NULL",
            )
            .bind(req.workspace_id.as_str())
            .bind(&member.user_id)
            .bind(role.as_db_str())
            .bind(req.caller_user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("upsert synced workspace_roles", &e))?;
        }

        // Level 5: If any member was removed, revoke their active envelopes in this workspace
        // (`ORDER BY envelope_id ASC FOR UPDATE`) and mark the already-locked L2 manifest stale.
        let mut revoked_envelopes = 0u64;
        let mut wkek_marked_stale = false;
        if !removed_user_id_strings.is_empty() {
            let removed_vec: Vec<String> = removed_user_id_strings.iter().cloned().collect();
            revoked_envelopes = sqlx::query(
                "WITH locked AS MATERIALIZED ( \
                     SELECT envelope_id FROM wrapped_key_envelopes \
                     WHERE workspace_id = $1 AND recipient_user_id = ANY($2) AND status = 'active' \
                     ORDER BY envelope_id ASC \
                     FOR UPDATE \
                 ) \
                 UPDATE wrapped_key_envelopes e \
                 SET status = 'revoked', revoked_at = $3 \
                 FROM locked \
                 WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
            )
            .bind(req.workspace_id.as_str())
            .bind(&removed_vec)
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke removed member envelopes", &e))?
            .rows_affected();

            let manifest_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS ( \
                   SELECT 1 FROM opaque_resources \
                   WHERE workspace_id = $1 AND resource_id IN ($2, $3) \
                 )",
            )
            .bind(req.workspace_id.as_str())
            .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check manifest existence for stale mark", &e))?;
            if manifest_exists {
                pg_mark_workspace_manifests_stale_tx(
                    &mut tx,
                    &ws_ids,
                    WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
                    req.now,
                )
                .await?;
                wkek_marked_stale = true;
            }
        }

        // Release edit leases for BOTH removed members AND members downgraded to Viewer
        // (strictly at Level 5 after wrapped_key_envelopes; NOT nested inside removed-only check).
        let mut lease_evict_users: BTreeSet<String> = removed_user_id_strings.clone();
        for member in &req.statement.members {
            if !authority_role_to_workspace_role(member.role)
                .allows_action(PolicyAction::KeyUnwrapEdit)
            {
                lease_evict_users.insert(member.user_id.clone());
            }
        }
        if !lease_evict_users.is_empty() {
            let evict_vec: Vec<String> = lease_evict_users.into_iter().collect();
            pg_delete_edit_leases_without_resource_edit_role_tx(
                &mut tx,
                &req.workspace_id,
                &evict_vec,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit append_workspace_authority_statement tx", &e))?;

        let removed_user_ids = removed_user_id_strings
            .into_iter()
            .map(|uid| UserId::new(uid).map_err(ServerError::from))
            .collect::<Result<Vec<_>, _>>()?;
        let affected_stale_workspace_ids = if wkek_marked_stale {
            vec![req.workspace_id]
        } else {
            Vec::new()
        };

        Ok(AppendWorkspaceAuthorityResult {
            statement: record,
            removed_user_ids,
            revoked_envelopes,
            wkek_marked_stale,
            affected_stale_workspace_ids,
        })
    }

    async fn user_appeared_in_workspace_authority_history(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
    ) -> Result<bool, ServerError> {
        let records = self
            .list_workspace_authority_statements(workspace_id, None)
            .await?;
        for rec in records {
            let stmt = rec.to_statement()?;
            if stmt.members.iter().any(|m| m.user_id == user_id.as_str()) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn parse_account_root_identity_row(
    row: &sqlx::postgres::PgRow,
) -> Result<AccountRootIdentityRecord, ServerError> {
    let raw_uid: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read account_root_identities.user_id", &e))?;
    let raw_gen: i64 = row
        .try_get("root_generation")
        .map_err(|e| map_sqlx_err("read account_root_identities.root_generation", &e))?;
    let pk_vec: Vec<u8> = row
        .try_get("root_signing_pk_ed25519")
        .map_err(|e| map_sqlx_err("read account_root_identities.root_signing_pk_ed25519", &e))?;
    let raw_alg: String = row
        .try_get("signature_algorithm")
        .map_err(|e| map_sqlx_err("read account_root_identities.signature_algorithm", &e))?;
    let pq_signing_pk: Option<Vec<u8>> = row
        .try_get("pq_signing_pk")
        .map_err(|e| map_sqlx_err("read account_root_identities.pq_signing_pk", &e))?;
    let raw_seq: i64 = row
        .try_get("current_roster_seq")
        .map_err(|e| map_sqlx_err("read account_root_identities.current_roster_seq", &e))?;
    let raw_hash: Option<Vec<u8>> = row
        .try_get("current_roster_hash")
        .map_err(|e| map_sqlx_err("read account_root_identities.current_roster_hash", &e))?;
    let created_at: DateTime<Utc> = row
        .try_get("created_at")
        .map_err(|e| map_sqlx_err("read account_root_identities.created_at", &e))?;
    let updated_at: DateTime<Utc> = row
        .try_get("updated_at")
        .map_err(|e| map_sqlx_err("read account_root_identities.updated_at", &e))?;

    let signature_algorithm = SigningAlgorithm::from_str_name(&raw_alg).map_err(|err| {
        ServerError::Internal(format!(
            "invalid signature_algorithm in account_root_identities: {err}"
        ))
    })?;
    let current_roster_hash = raw_hash
        .as_deref()
        .map(|b| pg_bytes_to_array::<32>(b, "current_roster_hash"))
        .transpose()?;

    Ok(AccountRootIdentityRecord {
        user_id: UserId::new(raw_uid)?,
        root_generation: pg_i64_to_u64(raw_gen, "root_generation")?,
        root_signing_pk_ed25519: pg_bytes_to_array::<ED25519_PUBLIC_KEY_LEN>(
            &pk_vec,
            "root_signing_pk_ed25519",
        )?,
        signature_algorithm,
        pq_signing_pk,
        current_roster_seq: pg_i64_to_u64(raw_seq, "current_roster_seq")?,
        current_roster_hash,
        created_at,
        updated_at,
    })
}

fn parse_device_roster_statement_row(
    row: &sqlx::postgres::PgRow,
) -> Result<DeviceRosterStatementRecord, ServerError> {
    let raw_uid: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read device_roster_statements.user_id", &e))?;
    let raw_gen: i64 = row
        .try_get("root_generation")
        .map_err(|e| map_sqlx_err("read device_roster_statements.root_generation", &e))?;
    let raw_seq: i64 = row
        .try_get("roster_seq")
        .map_err(|e| map_sqlx_err("read device_roster_statements.roster_seq", &e))?;
    let prev_hash_vec: Vec<u8> = row
        .try_get("prev_hash")
        .map_err(|e| map_sqlx_err("read device_roster_statements.prev_hash", &e))?;
    let stmt_hash_vec: Vec<u8> = row
        .try_get("statement_hash")
        .map_err(|e| map_sqlx_err("read device_roster_statements.statement_hash", &e))?;
    let canonical_payload: Vec<u8> = row
        .try_get("canonical_payload")
        .map_err(|e| map_sqlx_err("read device_roster_statements.canonical_payload", &e))?;
    let raw_alg: String = row
        .try_get("signature_algorithm")
        .map_err(|e| map_sqlx_err("read device_roster_statements.signature_algorithm", &e))?;
    let sig_vec: Vec<u8> = row
        .try_get("signature")
        .map_err(|e| map_sqlx_err("read device_roster_statements.signature", &e))?;
    let pq_signature: Option<Vec<u8>> = row
        .try_get("pq_signature")
        .map_err(|e| map_sqlx_err("read device_roster_statements.pq_signature", &e))?;
    let issued_at: DateTime<Utc> = row
        .try_get("issued_at")
        .map_err(|e| map_sqlx_err("read device_roster_statements.issued_at", &e))?;
    let recorded_at: DateTime<Utc> = row
        .try_get("recorded_at")
        .map_err(|e| map_sqlx_err("read device_roster_statements.recorded_at", &e))?;

    let signature_algorithm = SigningAlgorithm::from_str_name(&raw_alg).map_err(|err| {
        ServerError::Internal(format!(
            "invalid signature_algorithm in device_roster_statements: {err}"
        ))
    })?;

    Ok(DeviceRosterStatementRecord {
        user_id: UserId::new(raw_uid)?,
        root_generation: pg_i64_to_u64(raw_gen, "root_generation")?,
        roster_seq: pg_i64_to_u64(raw_seq, "roster_seq")?,
        prev_hash: pg_bytes_to_array::<32>(&prev_hash_vec, "prev_hash")?,
        statement_hash: pg_bytes_to_array::<32>(&stmt_hash_vec, "statement_hash")?,
        canonical_payload,
        signature_algorithm,
        signature: pg_bytes_to_array::<64>(&sig_vec, "signature")?,
        pq_signature,
        issued_at,
        recorded_at,
    })
}

fn parse_workspace_authority_statement_row(
    row: &sqlx::postgres::PgRow,
) -> Result<WorkspaceAuthorityStatementRecord, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.workspace_id", &e))?;
    let raw_seq: i64 = row
        .try_get("authority_seq")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.authority_seq", &e))?;
    let raw_genesis_wk: i32 = row
        .try_get("genesis_wk_version")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.genesis_wk_version", &e))?;
    let prev_hash_vec: Vec<u8> = row
        .try_get("prev_hash")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.prev_hash", &e))?;
    let stmt_hash_vec: Vec<u8> = row.try_get("authority_statement_hash").map_err(|e| {
        map_sqlx_err(
            "read workspace_authority_statements.authority_statement_hash",
            &e,
        )
    })?;
    let raw_signer: String = row
        .try_get("signer_user_id")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.signer_user_id", &e))?;
    let canonical_payload: Vec<u8> = row
        .try_get("canonical_payload")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.canonical_payload", &e))?;
    let raw_alg: String = row.try_get("signature_algorithm").map_err(|e| {
        map_sqlx_err(
            "read workspace_authority_statements.signature_algorithm",
            &e,
        )
    })?;
    let sig_vec: Vec<u8> = row
        .try_get("signature")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.signature", &e))?;
    let pq_signature: Option<Vec<u8>> = row
        .try_get("pq_signature")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.pq_signature", &e))?;
    let issued_at: DateTime<Utc> = row
        .try_get("issued_at")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.issued_at", &e))?;
    let recorded_at: DateTime<Utc> = row
        .try_get("recorded_at")
        .map_err(|e| map_sqlx_err("read workspace_authority_statements.recorded_at", &e))?;

    let signature_algorithm = SigningAlgorithm::from_str_name(&raw_alg).map_err(|err| {
        ServerError::Internal(format!(
            "invalid signature_algorithm in workspace_authority_statements: {err}"
        ))
    })?;

    Ok(WorkspaceAuthorityStatementRecord {
        workspace_id: WorkspaceId::new(raw_ws)?,
        authority_seq: pg_i64_to_u64(raw_seq, "authority_seq")?,
        genesis_wk_version: pg_i32_to_u32(raw_genesis_wk, "genesis_wk_version")?,
        prev_hash: pg_bytes_to_array::<32>(&prev_hash_vec, "prev_hash")?,
        authority_statement_hash: pg_bytes_to_array::<32>(
            &stmt_hash_vec,
            "authority_statement_hash",
        )?,
        signer_user_id: UserId::new(raw_signer)?,
        canonical_payload,
        signature_algorithm,
        signature: pg_bytes_to_array::<64>(&sig_vec, "signature")?,
        pq_signature,
        issued_at,
        recorded_at,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_wkek_epoch_commitment_row(
    row: &sqlx::postgres::PgRow,
) -> Result<WkekEpochCommitmentRecord, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.workspace_id", &e))?;
    let raw_wk_ver: i32 = row
        .try_get("wk_version")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.wk_version", &e))?;
    let prev_hash_vec: Vec<u8> = row.try_get("prev_commitment_hash").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.prev_commitment_hash",
            &e,
        )
    })?;
    let hash_vec: Vec<u8> = row
        .try_get("commitment_hash")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.commitment_hash", &e))?;
    let raw_auth_seq: i64 = row
        .try_get("authority_seq")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.authority_seq", &e))?;
    let auth_hash_vec: Vec<u8> = row.try_get("authority_statement_hash").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.authority_statement_hash",
            &e,
        )
    })?;
    let key_comm_vec: Vec<u8> = row.try_get("wkek_key_commitment").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.wkek_key_commitment",
            &e,
        )
    })?;
    let recip_hash_vec: Vec<u8> = row.try_get("recipient_devices_hash").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.recipient_devices_hash",
            &e,
        )
    })?;
    let raw_posture: String = row
        .try_get("wrap_posture")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.wrap_posture", &e))?;
    let raw_suite: String = row.try_get("payload_cipher_suite").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.payload_cipher_suite",
            &e,
        )
    })?;
    let raw_signer: String = row
        .try_get("signer_user_id")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.signer_user_id", &e))?;
    let raw_signer_gen: i64 = row.try_get("signer_root_generation").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.signer_root_generation",
            &e,
        )
    })?;
    let raw_signer_seq: i64 = row.try_get("signer_roster_seq").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.signer_roster_seq",
            &e,
        )
    })?;
    let raw_signer_dev: Option<String> = row
        .try_get("signer_device_id")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.signer_device_id", &e))?;
    let canonical_payload: Vec<u8> = row.try_get("canonical_payload").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.canonical_payload",
            &e,
        )
    })?;
    let raw_alg: String = row.try_get("signature_algorithm").map_err(|e| {
        map_sqlx_err(
            "read workspace_wkek_epoch_commitments.signature_algorithm",
            &e,
        )
    })?;
    let sig_vec: Vec<u8> = row
        .try_get("signature")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.signature", &e))?;
    let pq_signature: Option<Vec<u8>> = row
        .try_get("pq_signature")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.pq_signature", &e))?;
    let issued_at: DateTime<Utc> = row
        .try_get("issued_at")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.issued_at", &e))?;
    let recorded_at: DateTime<Utc> = row
        .try_get("recorded_at")
        .map_err(|e| map_sqlx_err("read workspace_wkek_epoch_commitments.recorded_at", &e))?;

    let wrap_posture = WkekWrapPosture::from_str_name(&raw_posture).map_err(|err| {
        ServerError::Internal(format!(
            "invalid wrap_posture in workspace_wkek_epoch_commitments: {err}"
        ))
    })?;
    let payload_cipher_suite = CipherSuite::from_str_name(&raw_suite).ok_or_else(|| {
        ServerError::Internal(format!(
            "invalid payload_cipher_suite in workspace_wkek_epoch_commitments: `{raw_suite}`"
        ))
    })?;
    let signature_algorithm = SigningAlgorithm::from_str_name(&raw_alg).map_err(|err| {
        ServerError::Internal(format!(
            "invalid signature_algorithm in workspace_wkek_epoch_commitments: {err}"
        ))
    })?;
    let signer_device_id = raw_signer_dev.map(DeviceId::new).transpose()?;

    Ok(WkekEpochCommitmentRecord {
        workspace_id: WorkspaceId::new(raw_ws)?,
        wk_version: pg_i32_to_u32(raw_wk_ver, "wk_version")?,
        prev_commitment_hash: pg_bytes_to_array::<32>(&prev_hash_vec, "prev_commitment_hash")?,
        commitment_hash: pg_bytes_to_array::<32>(&hash_vec, "commitment_hash")?,
        authority_seq: pg_i64_to_u64(raw_auth_seq, "authority_seq")?,
        authority_statement_hash: pg_bytes_to_array::<32>(
            &auth_hash_vec,
            "authority_statement_hash",
        )?,
        wkek_key_commitment: pg_bytes_to_array::<32>(&key_comm_vec, "wkek_key_commitment")?,
        recipient_devices_hash: pg_bytes_to_array::<32>(&recip_hash_vec, "recipient_devices_hash")?,
        wrap_posture,
        payload_cipher_suite,
        signer_user_id: UserId::new(raw_signer)?,
        signer_root_generation: pg_i64_to_u64(raw_signer_gen, "signer_root_generation")?,
        signer_roster_seq: pg_i64_to_u64(raw_signer_seq, "signer_roster_seq")?,
        signer_device_id,
        canonical_payload,
        signature_algorithm,
        signature: pg_bytes_to_array::<64>(&sig_vec, "signature")?,
        pq_signature,
        issued_at,
        recorded_at,
    })
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505"))
}

fn unique_violation_constraint(err: &sqlx::Error) -> Option<&str> {
    match err {
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505") => {
            db_err.constraint()
        }
        _ => None,
    }
}

fn map_opaque_resource_insert_err(context: &'static str, err: &sqlx::Error) -> ServerError {
    if is_unique_violation(err) {
        if unique_violation_constraint(err)
            == Some("uq_opaque_resources_single_manifest_per_workspace")
        {
            ServerError::Conflict {
                code: "WORKSPACE_MANIFEST_ALREADY_EXISTS",
                message: "a workspace manifest resource already exists for this workspace"
                    .to_owned(),
            }
        } else {
            ServerError::Conflict {
                code: "RESOURCE_ALREADY_EXISTS",
                message: "opaque resource already exists in this workspace".to_owned(),
            }
        }
    } else {
        map_sqlx_err(context, err)
    }
}

async fn pg_insert_envelope_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    envelope: &WrappedKeyEnvelopeRecord,
) -> Result<WrappedKeyEnvelopeRecord, ServerError> {
    let ver_i32 = u32_to_pg_i32(envelope.key_version, "key_version")?;

    let existing_rows = sqlx::query(
        "SELECT envelope_id, status FROM wrapped_key_envelopes \
         WHERE envelope_id = $1 \
            OR (workspace_id = $2 AND resource_id = $3 AND recipient_device_id = $4 AND key_version = $5)",
    )
    .bind(envelope.envelope_id)
    .bind(envelope.workspace_id.as_str())
    .bind(envelope.resource_id.as_str())
    .bind(envelope.recipient_device_id.as_str())
    .bind(ver_i32)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("check existing wrapped_key_envelope", &e))?;

    for existing in &existing_rows {
        let existing_id: Uuid = existing
            .try_get("envelope_id")
            .map_err(|e| map_sqlx_err("read existing envelope_id", &e))?;
        if existing_id == envelope.envelope_id {
            return Err(ServerError::Conflict {
                code: "ENVELOPE_ALREADY_EXISTS",
                message: "envelope_id already exists".to_owned(),
            });
        }
    }
    if let Some(existing) = existing_rows.first() {
        let status_str: String = existing
            .try_get("status")
            .map_err(|e| map_sqlx_err("read existing envelope status", &e))?;
        if WrappedEnvelopeStatus::from_db_str(&status_str)? == WrappedEnvelopeStatus::Revoked {
            return Err(ServerError::Conflict {
                code: "ENVELOPE_REVOKED_AT_VERSION",
                message: "an envelope for this resource, device, and key_version was previously revoked; rotate the resource or workspace key version before re-granting access"
                    .to_owned(),
            });
        }
        return Err(ServerError::Conflict {
            code: "ENVELOPE_VERSION_CONFLICT",
            message: "an envelope already exists for this resource, device, and key_version"
                .to_owned(),
        });
    }

    let row = sqlx::query(
        "INSERT INTO wrapped_key_envelopes \
         (envelope_id, workspace_id, resource_id, recipient_user_id, recipient_device_id, \
          key_version, wrap_algorithm, payload_cipher_suite, ephemeral_public_key, kem_ciphertext, \
          nonce, wrapped_key_ciphertext, integrity_tag, aad_context, status, created_at, revoked_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
         RETURNING envelope_id, workspace_id, resource_id, recipient_user_id, recipient_device_id, \
                   key_version, wrap_algorithm, payload_cipher_suite, ephemeral_public_key, kem_ciphertext, \
                   nonce, wrapped_key_ciphertext, integrity_tag, aad_context, status, created_at, revoked_at",
    )
    .bind(envelope.envelope_id)
    .bind(envelope.workspace_id.as_str())
    .bind(envelope.resource_id.as_str())
    .bind(envelope.recipient_user_id.as_str())
    .bind(envelope.recipient_device_id.as_str())
    .bind(ver_i32)
    .bind(envelope.wrap_algorithm.as_str())
    .bind(envelope.payload_cipher_suite.as_str())
    .bind(envelope.ephemeral_public_key.as_slice())
    .bind(envelope.kem_ciphertext.as_deref())
    .bind(envelope.nonce.as_slice())
    .bind(&envelope.wrapped_key_ciphertext)
    .bind(envelope.integrity_tag.as_slice())
    .bind(&envelope.aad_context)
    .bind(envelope.status.as_db_str())
    .bind(envelope.created_at)
    .bind(envelope.revoked_at)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            if unique_violation_constraint(&err) == Some("wrapped_key_envelopes_pkey") {
                ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                }
            } else {
                ServerError::Conflict {
                    code: "ENVELOPE_VERSION_CONFLICT",
                    message: "an envelope already exists for this resource, device, and key_version"
                        .to_owned(),
                }
            }
        } else {
            map_sqlx_err("insert wrapped_key_envelope", &err)
        }
    })?;
    parse_wrapped_envelope_row(&row)
}

/// ADR-005 §3.4.1 Level 3b helper: lock accounts in deterministic `user_id ASC` order `FOR SHARE`
/// strictly before acquiring Level 4 `device_public_keys` locks so subsequent Level 5 FK inserts
/// referencing `accounts(user_id)` never invert the Global Lock Hierarchy (`L4 -> L3b`).
async fn pg_lock_accounts_for_share_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_ids: &[String],
    context: &'static str,
) -> Result<(), ServerError> {
    if user_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "SELECT 1 \
         FROM accounts \
         WHERE user_id = ANY($1) \
         ORDER BY user_id ASC \
         FOR SHARE",
    )
    .bind(user_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err(context, &e))?;
    Ok(())
}

/// Level 3b manifest recipient verification (ADR-005 §3.4.1, H-2):
/// Must be called strictly AFTER Level 1 (`workspace_role_lock_key`) and Level 2 (manifest lock)
/// and strictly BEFORE Level 4 (`device_public_keys FOR SHARE`). Locks all unique recipient
/// `accounts` rows (plus optional commitment `caller_user_id`) in deterministic `user_id ASC`
/// order (`FOR SHARE`), verifying each recipient account exists with `status = 'active'` and
/// holds an active workspace-level role (`resource_id = ''`).
async fn pg_verify_manifest_recipients_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    envelopes: &[WrappedKeyEnvelopeRecord],
    extra_lock_user_ids: &[&UserId],
) -> Result<HashMap<String, AccountStatus>, ServerError> {
    let recipient_user_ids: Vec<String> = envelopes
        .iter()
        .map(|env| env.recipient_user_id.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut lock_user_id_set: BTreeSet<String> = recipient_user_ids.iter().cloned().collect();
    for extra_uid in extra_lock_user_ids {
        lock_user_id_set.insert(extra_uid.as_str().to_owned());
    }
    let lock_user_ids: Vec<String> = lock_user_id_set.into_iter().collect();
    if lock_user_ids.is_empty() {
        return Ok(HashMap::new());
    }

    let account_statuses = pg_lock_accounts_status_for_share_tx(
        tx,
        &lock_user_ids,
        "lock recipient accounts FOR SHARE for manifest envelopes",
    )
    .await?;

    if recipient_user_ids.is_empty() {
        return Ok(account_statuses);
    }

    let role_rows = sqlx::query(
        "SELECT DISTINCT user_id \
         FROM workspace_roles \
         WHERE workspace_id = $1 \
           AND resource_id = '' \
           AND revoked_at IS NULL \
           AND user_id = ANY($2)",
    )
    .bind(workspace_id.as_str())
    .bind(&recipient_user_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| {
        map_sqlx_err(
            "verify workspace role membership for manifest envelopes",
            &e,
        )
    })?;

    let mut active_role_members = HashSet::with_capacity(role_rows.len());
    for row in role_rows {
        let uid: String = row
            .try_get("user_id")
            .map_err(|e| map_sqlx_err("read workspace member user_id", &e))?;
        active_role_members.insert(uid);
    }

    for env in envelopes {
        let status = account_statuses
            .get(env.recipient_user_id.as_str())
            .ok_or_else(|| ServerError::NotFound("recipient user account not found".to_owned()))?;
        if *status != AccountStatus::Active {
            return Err(ServerError::Conflict {
                code: "RECIPIENT_ACCOUNT_INACTIVE",
                message: "cannot publish wrapped key envelope for an inactive recipient account"
                    .to_owned(),
            });
        }
        if !active_role_members.contains(env.recipient_user_id.as_str()) {
            return Err(ServerError::Conflict {
                code: "RECIPIENT_NOT_IN_WORKSPACE",
                message: format!(
                    "recipient user `{}` does not hold an active workspace-level role in workspace `{}`",
                    env.recipient_user_id, workspace_id
                ),
            });
        }
    }
    Ok(account_statuses)
}

async fn pg_verify_active_device_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    recipient_user_id: &UserId,
    recipient_device_id: &DeviceId,
    wrap_algorithm: KeyWrapAlgorithm,
) -> Result<(), ServerError> {
    let row = sqlx::query(
        "SELECT user_id, status, algorithm FROM device_public_keys WHERE device_id = $1 FOR SHARE",
    )
    .bind(recipient_device_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("verify recipient device", &e))?
    .ok_or_else(|| ServerError::NotFound("recipient device key not found".to_owned()))?;

    let owner: String = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_err("read device owner", &e))?;
    let status_str: String = row
        .try_get("status")
        .map_err(|e| map_sqlx_err("read device status", &e))?;
    let algorithm_str: String = row
        .try_get("algorithm")
        .map_err(|e| map_sqlx_err("read device algorithm", &e))?;
    if owner != recipient_user_id.as_str() {
        return Err(ServerError::Conflict {
            code: "DEVICE_OWNERSHIP_MISMATCH",
            message: "recipient_device_id does not belong to recipient_user_id".to_owned(),
        });
    }
    if DeviceKeyStatus::from_db_str(&status_str)? != DeviceKeyStatus::Active {
        return Err(ServerError::Conflict {
            code: "DEVICE_KEY_REVOKED",
            message: "cannot store wrapped key envelope for a revoked device".to_owned(),
        });
    }
    let device_algorithm = DevicePublicKeyAlgorithm::from_db_str(&algorithm_str)?;
    validate_envelope_device_algorithm_compatibility(device_algorithm, wrap_algorithm)?;
    Ok(())
}

async fn pg_insert_workspace_wrapped_dek_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    wrapped_dek: &WorkspaceWrappedDekRecord,
) -> Result<WorkspaceWrappedDekRecord, ServerError> {
    let ver_i32 = u32_to_pg_i32(wrapped_dek.key_version, "key_version")?;
    let wk_ver_i32 = u32_to_pg_i32(wrapped_dek.wk_version, "wk_version")?;
    let row = sqlx::query(
        "INSERT INTO workspace_wrapped_deks \
         (wrapped_dek_id, workspace_id, resource_id, key_version, wk_version, \
          wrap_algorithm, payload_cipher_suite, nonce, wrapped_dek_ciphertext, \
          integrity_tag, aad_context, status, created_at, revoked_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
         RETURNING wrapped_dek_id, workspace_id, resource_id, key_version, wk_version, \
                   wrap_algorithm, payload_cipher_suite, nonce, wrapped_dek_ciphertext, \
                   integrity_tag, aad_context, status, created_at, revoked_at",
    )
    .bind(wrapped_dek.wrapped_dek_id)
    .bind(wrapped_dek.workspace_id.as_str())
    .bind(wrapped_dek.resource_id.as_str())
    .bind(ver_i32)
    .bind(wk_ver_i32)
    .bind(wrapped_dek.wrap_algorithm.as_str())
    .bind(wrapped_dek.payload_cipher_suite.as_str())
    .bind(wrapped_dek.nonce.as_slice())
    .bind(&wrapped_dek.wrapped_dek_ciphertext)
    .bind(wrapped_dek.integrity_tag.as_slice())
    .bind(&wrapped_dek.aad_context)
    .bind(wrapped_dek.status.as_db_str())
    .bind(wrapped_dek.created_at)
    .bind(wrapped_dek.revoked_at)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            if unique_violation_constraint(&err) == Some("workspace_wrapped_deks_pkey") {
                ServerError::Conflict {
                    code: "WRAPPED_DEK_ALREADY_EXISTS",
                    message: "wrapped_dek_id already exists".to_owned(),
                }
            } else {
                ServerError::Conflict {
                    code: "WRAPPED_DEK_VERSION_CONFLICT",
                    message:
                        "a workspace_wrapped_dek already exists for this resource and key_version"
                            .to_owned(),
                }
            }
        } else {
            map_sqlx_err("insert workspace_wrapped_deks", &err)
        }
    })?;
    parse_workspace_wrapped_dek_row(&row)
}

async fn pg_lock_workspace_manifest_epoch_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
) -> Result<Option<WorkspaceWkekEpochState>, ServerError> {
    let row = sqlx::query(
        "SELECT current_key_version, wkek_epoch_status, wkek_stale_reason, wkek_stale_since \
         FROM opaque_resources \
         WHERE workspace_id = $1 AND resource_id IN ($2, $3) \
         ORDER BY CASE WHEN resource_id = $2 THEN 0 ELSE 1 END \
         LIMIT 1 FOR SHARE",
    )
    .bind(workspace_id.as_str())
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("lock workspace manifest epoch state", &e))?;

    match row {
        Some(r) => {
            let raw_ver: i32 = r
                .try_get("current_key_version")
                .map_err(|e| map_sqlx_err("read workspace manifest current_key_version", &e))?;
            let raw_status: String = r
                .try_get("wkek_epoch_status")
                .map_err(|e| map_sqlx_err("read workspace manifest wkek_epoch_status", &e))?;
            let stale_reason: Option<String> = r
                .try_get("wkek_stale_reason")
                .map_err(|e| map_sqlx_err("read workspace manifest wkek_stale_reason", &e))?;
            let stale_since: Option<DateTime<Utc>> = r
                .try_get("wkek_stale_since")
                .map_err(|e| map_sqlx_err("read workspace manifest wkek_stale_since", &e))?;
            Ok(Some(WorkspaceWkekEpochState {
                wk_version: pg_i32_to_u32(raw_ver, "current_key_version")?,
                status: WkekEpochStatus::from_db_str(&raw_status)?,
                stale_reason,
                stale_since,
            }))
        }
        None => Ok(None),
    }
}

async fn pg_lock_workspace_manifests_for_update_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_ids: &[String],
) -> Result<(), ServerError> {
    if workspace_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "SELECT workspace_id, resource_id \
         FROM opaque_resources \
         WHERE workspace_id = ANY($1) \
           AND resource_id IN ($2, $3) \
         ORDER BY workspace_id ASC, resource_id ASC \
         FOR UPDATE",
    )
    .bind(workspace_ids)
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("lock workspace manifests FOR UPDATE in sorted order", &e))?;
    Ok(())
}

async fn pg_mark_workspace_manifests_stale_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_ids: &[String],
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), ServerError> {
    if workspace_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE opaque_resources \
         SET wkek_epoch_status = 'stale', \
             wkek_stale_reason = COALESCE(wkek_stale_reason, $4), \
             wkek_stale_since = COALESCE(wkek_stale_since, $5), \
             updated_at = CASE WHEN wkek_epoch_status = 'active' THEN $5 ELSE updated_at END \
         WHERE workspace_id = ANY($1) \
           AND resource_id IN ($2, $3)",
    )
    .bind(workspace_ids)
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(reason)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("mark workspace manifests stale", &e))?;
    Ok(())
}

async fn pg_delete_edit_leases_for_device_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    device_id: &DeviceId,
) -> Result<u64, ServerError> {
    let deleted = sqlx::query(
        "WITH locked AS MATERIALIZED ( \
             SELECT l.workspace_id, l.resource_id \
             FROM document_edit_leases l \
             WHERE l.holder_device_id = $1 \
             ORDER BY l.workspace_id ASC, l.resource_id ASC \
             FOR UPDATE OF l \
         ) \
         DELETE FROM document_edit_leases l \
         USING locked \
         WHERE l.workspace_id = locked.workspace_id \
           AND l.resource_id = locked.resource_id",
    )
    .bind(device_id.as_str())
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("cascade-delete edit leases for device", &e))?
    .rows_affected();
    Ok(deleted)
}

async fn pg_delete_edit_leases_for_devices_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    device_ids: &[String],
) -> Result<u64, ServerError> {
    if device_ids.is_empty() {
        return Ok(0);
    }
    let deleted = sqlx::query(
        "WITH locked AS MATERIALIZED ( \
             SELECT l.workspace_id, l.resource_id \
             FROM document_edit_leases l \
             WHERE l.holder_device_id = ANY($1) \
             ORDER BY l.workspace_id ASC, l.resource_id ASC \
             FOR UPDATE OF l \
         ) \
         DELETE FROM document_edit_leases l \
         USING locked \
         WHERE l.workspace_id = locked.workspace_id \
           AND l.resource_id = locked.resource_id",
    )
    .bind(device_ids)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("cascade-delete edit leases for devices", &e))?
    .rows_affected();
    Ok(deleted)
}

async fn pg_delete_edit_leases_for_user_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &UserId,
) -> Result<u64, ServerError> {
    let deleted = sqlx::query(
        "WITH locked AS MATERIALIZED ( \
             SELECT l.workspace_id, l.resource_id \
             FROM document_edit_leases l \
             WHERE l.holder_user_id = $1 \
             ORDER BY l.workspace_id ASC, l.resource_id ASC \
             FOR UPDATE OF l \
         ) \
         DELETE FROM document_edit_leases l \
         USING locked \
         WHERE l.workspace_id = locked.workspace_id \
           AND l.resource_id = locked.resource_id",
    )
    .bind(user_id.as_str())
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("cascade-delete edit leases for user", &e))?
    .rows_affected();
    Ok(deleted)
}

async fn pg_delete_edit_leases_for_user_devices_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    device_ids: &[String],
) -> Result<u64, ServerError> {
    if device_ids.is_empty() {
        return Ok(0);
    }
    let deleted = sqlx::query(
        "WITH locked AS MATERIALIZED ( \
             SELECT l.workspace_id, l.resource_id \
             FROM document_edit_leases l \
             WHERE l.holder_user_id = $1 \
               AND l.holder_device_id = ANY($2) \
             ORDER BY l.workspace_id ASC, l.resource_id ASC \
             FOR UPDATE OF l \
         ) \
         DELETE FROM document_edit_leases l \
         USING locked \
         WHERE l.workspace_id = locked.workspace_id \
           AND l.resource_id = locked.resource_id",
    )
    .bind(user_id)
    .bind(device_ids)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("cascade-delete edit leases for user devices", &e))?
    .rows_affected();
    Ok(deleted)
}

async fn pg_delete_edit_leases_for_user_in_workspace_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    user_id: &UserId,
) -> Result<u64, ServerError> {
    let deleted = sqlx::query(
        "WITH locked AS MATERIALIZED ( \
             SELECT l.workspace_id, l.resource_id \
             FROM document_edit_leases l \
             WHERE l.workspace_id = $1 \
               AND l.holder_user_id = $2 \
             ORDER BY l.workspace_id ASC, l.resource_id ASC \
             FOR UPDATE OF l \
         ) \
         DELETE FROM document_edit_leases l \
         USING locked \
         WHERE l.workspace_id = locked.workspace_id \
           AND l.resource_id = locked.resource_id",
    )
    .bind(workspace_id.as_str())
    .bind(user_id.as_str())
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("cascade-delete edit leases for user in workspace", &e))?
    .rows_affected();
    Ok(deleted)
}

/// Must be called while holding Level 1 (`workspace_role_lock_key(workspace_id)`).
/// Deletes leases held by `user_ids` in `workspace_id` EXCEPT on resources where the
/// user still holds an active resource-scoped `Editor | Admin | Owner` role.
async fn pg_delete_edit_leases_without_resource_edit_role_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    user_ids: &[String],
) -> Result<u64, ServerError> {
    if user_ids.is_empty() {
        return Ok(0);
    }
    let deleted = sqlx::query(
        "WITH locked AS MATERIALIZED ( \
             SELECT l.workspace_id, l.resource_id \
             FROM document_edit_leases l \
             WHERE l.workspace_id = $1 \
               AND l.holder_user_id = ANY($2) \
               AND NOT EXISTS ( \
                   SELECT 1 FROM workspace_roles r \
                   WHERE r.workspace_id = l.workspace_id \
                     AND r.resource_id = l.resource_id \
                     AND r.resource_id <> '' \
                     AND r.user_id = l.holder_user_id \
                     AND r.revoked_at IS NULL \
                     AND r.role IN ('editor', 'admin', 'owner') \
               ) \
             ORDER BY l.workspace_id ASC, l.resource_id ASC \
             FOR UPDATE OF l \
         ) \
         DELETE FROM document_edit_leases l \
         USING locked \
         WHERE l.workspace_id = locked.workspace_id \
           AND l.resource_id = locked.resource_id",
    )
    .bind(workspace_id.as_str())
    .bind(user_ids)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("cascade-delete edit leases without resource edit role", &e))?
    .rows_affected();
    Ok(deleted)
}

/// Must be called while holding Level 1 (`workspace_role_lock_key(workspace_id)`).
/// Deletes the single lease `(workspace_id, resource_id)` if held by `user_id` AND
/// `user_id` does NOT hold an active workspace-level `Editor | Admin | Owner` role.
async fn pg_delete_edit_lease_for_resource_if_no_workspace_edit_role_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    user_id: &UserId,
) -> Result<u64, ServerError> {
    let has_ws_edit_role: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 FROM workspace_roles \
             WHERE workspace_id = $1 \
               AND resource_id = '' \
               AND user_id = $2 \
               AND revoked_at IS NULL \
               AND role IN ('editor', 'admin', 'owner') \
         )",
    )
    .bind(workspace_id.as_str())
    .bind(user_id.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("check workspace edit role before resource lease delete", &e))?;
    if has_ws_edit_role {
        return Ok(0);
    }
    let deleted = sqlx::query(
        "DELETE FROM document_edit_leases \
         WHERE workspace_id = $1 AND resource_id = $2 AND holder_user_id = $3",
    )
    .bind(workspace_id.as_str())
    .bind(resource_id.as_str())
    .bind(user_id.as_str())
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("cascade-delete resource edit lease", &e))?
    .rows_affected();
    Ok(deleted)
}

/// Locks and verifies caller authorization and liveness in strict ADR-005 order:
/// `L1 (advisory shared + workspace_roles) -> L3 (opaque_resources FOR SHARE) ->
///  L3b (accounts FOR SHARE) -> L4 (device_public_keys FOR SHARE) ->
///  L5a (sessions FOR SHARE) -> [L5a' (step_up_assertions FOR SHARE)]`,
/// strictly before any Level 5b `document_edit_leases` mutation.
async fn pg_lock_and_verify_edit_lease_auth_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    check: &EditLeaseAuthCheck<'_>,
) -> Result<(), ServerError> {
    // 1. ADR-005 Level 1: Shared workspace role advisory lock + active role verification
    //    (checked BEFORE L3 opaque_resources to preserve 403-before-404 zero existence oracle).
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(workspace_role_lock_key(check.workspace_id))
        .execute(&mut **tx)
        .await
        .map_err(|err| map_sqlx_err("acquire shared workspace role lock for edit lease", &err))?;

    let role_rows = sqlx::query(
        "SELECT resource_id, role \
         FROM workspace_roles \
         WHERE workspace_id = $1 \
           AND resource_id IN ('', $2) \
           AND user_id = $3 \
           AND revoked_at IS NULL",
    )
    .bind(check.workspace_id.as_str())
    .bind(check.resource_id.as_str())
    .bind(check.user_id.as_str())
    .fetch_all(&mut **tx)
    .await
    .map_err(|err| map_sqlx_err("verify workspace_roles for edit lease", &err))?;

    if role_rows.is_empty() {
        let message = if check.require_ws_manage {
            "policy denied workspace_manage: NO_ROLE_ASSIGNMENT"
        } else {
            "policy denied key_unwrap_edit: NO_ROLE_ASSIGNMENT"
        };
        return Err(ServerError::PolicyDenied {
            code: "NO_ROLE_ASSIGNMENT",
            message: message.to_owned(),
        });
    }

    let mut has_edit_role = false;
    let mut has_ws_owner_or_admin = false;
    for row in role_rows {
        let row_res_id: String = row
            .try_get("resource_id")
            .map_err(|err| map_sqlx_err("read workspace_roles.resource_id for edit lease", &err))?;
        let raw_role: String = row
            .try_get("role")
            .map_err(|err| map_sqlx_err("read workspace_roles.role for edit lease", &err))?;
        let role = WorkspaceRole::from_db_str(&raw_role)?;
        if role.allows_action(PolicyAction::KeyUnwrapEdit) {
            has_edit_role = true;
        }
        if row_res_id.is_empty() && matches!(role, WorkspaceRole::Owner | WorkspaceRole::Admin) {
            has_ws_owner_or_admin = true;
        }
    }

    if check.require_ws_manage {
        if !has_ws_owner_or_admin {
            return Err(ServerError::PolicyDenied {
                code: "ROLE_INSUFFICIENT",
                message: "policy denied workspace_manage: ROLE_INSUFFICIENT".to_owned(),
            });
        }
    } else if !has_edit_role {
        return Err(ServerError::PolicyDenied {
            code: "ROLE_INSUFFICIENT",
            message: "policy denied key_unwrap_edit: ROLE_INSUFFICIENT".to_owned(),
        });
    }

    // 2. ADR-005 Level 3: Lock target non-manifest opaque_resource FOR SHARE.
    let resource_exists = sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM opaque_resources \
         WHERE workspace_id = $1 AND resource_id = $2 \
         FOR SHARE",
    )
    .bind(check.workspace_id.as_str())
    .bind(check.resource_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|err| map_sqlx_err("lock opaque_resources for edit lease", &err))?;
    if resource_exists.is_none() {
        return Err(ServerError::NotFound(
            "opaque resource not found".to_owned(),
        ));
    }

    // 3. ADR-005 Level 3b: Lock owning account FOR SHARE before Level 4 so PostgreSQL's
    //    implicit FK `FOR KEY SHARE` on `accounts(holder_user_id)` never inverts L4 -> L3b.
    let account_row = sqlx::query("SELECT status FROM accounts WHERE user_id = $1 FOR SHARE")
        .bind(check.user_id.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|err| map_sqlx_err("lock accounts for edit lease", &err))?
        .ok_or(ServerError::SessionInvalid)?;
    let raw_account_status: String = account_row
        .try_get("status")
        .map_err(|err| map_sqlx_err("read accounts.status for edit lease", &err))?;
    let account_status = AccountStatus::from_db_str(&raw_account_status)?;
    if account_status != AccountStatus::Active {
        return Err(ServerError::AccountInactive {
            status: account_status,
        });
    }

    // 4. ADR-005 Level 4: Lock device FOR SHARE and verify ownership + Active status.
    pg_lock_and_verify_edit_lease_device_and_session_tx(tx, check).await
}

async fn pg_lock_and_verify_edit_lease_device_and_session_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    check: &EditLeaseAuthCheck<'_>,
) -> Result<(), ServerError> {
    // 4. ADR-005 Level 4: Lock device FOR SHARE and verify ownership + Active status.
    let device_row = sqlx::query(
        "SELECT user_id, status FROM device_public_keys WHERE device_id = $1 FOR SHARE",
    )
    .bind(check.device_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|err| map_sqlx_err("lock device_public_keys for edit lease", &err))?
    .ok_or(ServerError::DpopDeviceRevoked)?;
    let device_owner: String = device_row
        .try_get("user_id")
        .map_err(|err| map_sqlx_err("read device owner for edit lease", &err))?;
    let raw_device_status: String = device_row
        .try_get("status")
        .map_err(|err| map_sqlx_err("read device status for edit lease", &err))?;
    if device_owner != check.user_id.as_str()
        || DeviceKeyStatus::from_db_str(&raw_device_status)? != DeviceKeyStatus::Active
    {
        return Err(ServerError::DpopDeviceRevoked);
    }

    // 5. ADR-005 Level 5a: Lock caller session FOR SHARE strictly BEFORE L5b document_edit_leases,
    //    serializing against `revoke_session` (which takes FOR NO KEY UPDATE on `sessions` before L5b).
    let session_row = sqlx::query(
        "SELECT user_id, device_id, revoked_at, access_expires_at \
         FROM sessions \
         WHERE session_id = $1 \
         FOR SHARE",
    )
    .bind(check.session_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|err| map_sqlx_err("lock sessions for edit lease", &err))?
    .ok_or(ServerError::SessionInvalid)?;
    let session_user_id: String = session_row
        .try_get("user_id")
        .map_err(|err| map_sqlx_err("read session.user_id for edit lease", &err))?;
    if session_user_id != check.user_id.as_str() {
        return Err(ServerError::SessionInvalid);
    }
    let session_revoked_at: Option<DateTime<Utc>> = session_row
        .try_get("revoked_at")
        .map_err(|err| map_sqlx_err("read session.revoked_at for edit lease", &err))?;
    if session_revoked_at.is_some() {
        return Err(ServerError::SessionRevoked);
    }
    let session_access_expires_at: DateTime<Utc> = session_row
        .try_get("access_expires_at")
        .map_err(|err| map_sqlx_err("read session.access_expires_at for edit lease", &err))?;
    if check.now >= truncate_to_micros(session_access_expires_at) {
        return Err(ServerError::SessionExpired);
    }
    let session_device_id: Option<String> = session_row
        .try_get("device_id")
        .map_err(|err| map_sqlx_err("read session.device_id for edit lease", &err))?;
    if session_device_id.as_deref() != Some(check.device_id.as_str()) {
        return Err(ServerError::DpopSessionDeviceMismatch);
    }

    // 6. ADR-005 Level 5a': When force-releasing, lock and verify active step-up assertion.
    if check.require_ws_manage {
        let Some(assertion_id) = check.step_up_assertion_id else {
            return Err(ServerError::TotpStepUpInvalid);
        };
        let step_up_row = sqlx::query(
            "SELECT user_id, session_id, revoked_at, expires_at \
             FROM step_up_assertions \
             WHERE assertion_id = $1 \
             FOR SHARE",
        )
        .bind(assertion_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|err| map_sqlx_err("lock step_up_assertions for edit lease", &err))?
        .ok_or(ServerError::TotpStepUpInvalid)?;

        let step_up_user_id: String = step_up_row
            .try_get("user_id")
            .map_err(|err| map_sqlx_err("read step_up.user_id for edit lease", &err))?;
        let step_up_session_id: Uuid = step_up_row
            .try_get("session_id")
            .map_err(|err| map_sqlx_err("read step_up.session_id for edit lease", &err))?;
        let step_up_revoked_at: Option<DateTime<Utc>> = step_up_row
            .try_get("revoked_at")
            .map_err(|err| map_sqlx_err("read step_up.revoked_at for edit lease", &err))?;
        if step_up_user_id != check.user_id.as_str()
            || step_up_session_id != check.session_id
            || step_up_revoked_at.is_some()
        {
            return Err(ServerError::TotpStepUpInvalid);
        }
        let step_up_expires_at: DateTime<Utc> = step_up_row
            .try_get("expires_at")
            .map_err(|err| map_sqlx_err("read step_up.expires_at for edit lease", &err))?;
        if check.now >= truncate_to_micros(step_up_expires_at) {
            return Err(ServerError::TotpStepUpExpired);
        }
    }

    Ok(())
}

fn parse_edit_lease_view_row(row: &sqlx::postgres::PgRow) -> Result<EditLeaseView, ServerError> {
    let raw_ws: String = row
        .try_get("workspace_id")
        .map_err(|e| map_sqlx_err("read document_edit_leases.workspace_id", &e))?;
    let raw_res: String = row
        .try_get("resource_id")
        .map_err(|e| map_sqlx_err("read document_edit_leases.resource_id", &e))?;
    let raw_user: String = row
        .try_get("holder_user_id")
        .map_err(|e| map_sqlx_err("read document_edit_leases.holder_user_id", &e))?;
    let raw_dev: String = row
        .try_get("holder_device_id")
        .map_err(|e| map_sqlx_err("read document_edit_leases.holder_device_id", &e))?;
    let acquired_at: DateTime<Utc> = row
        .try_get("acquired_at")
        .map_err(|e| map_sqlx_err("read document_edit_leases.acquired_at", &e))?;
    let expires_at: DateTime<Utc> = row
        .try_get("expires_at")
        .map_err(|e| map_sqlx_err("read document_edit_leases.expires_at", &e))?;

    Ok(EditLeaseView {
        workspace_id: WorkspaceId::new(raw_ws)?,
        resource_id: ResourceId::new(raw_res)?,
        holder_user_id: UserId::new(raw_user)?,
        holder_device_id: DeviceId::new(raw_dev)?,
        acquired_at: truncate_to_micros(acquired_at),
        expires_at: truncate_to_micros(expires_at),
    })
}

async fn pg_discover_device_manifest_workspaces<'e, E>(
    executor: E,
    device_id: &DeviceId,
) -> Result<BTreeSet<String>, ServerError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows = sqlx::query(
        "SELECT DISTINCT r.workspace_id \
         FROM wrapped_key_envelopes e \
         JOIN opaque_resources r \
           ON r.workspace_id = e.workspace_id \
          AND r.resource_id = e.resource_id \
         WHERE e.recipient_device_id = $1 \
           AND r.resource_id IN ($2, $3) \
           AND e.key_version = r.current_key_version \
         ORDER BY r.workspace_id ASC",
    )
    .bind(device_id.as_str())
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_err("discover device affected manifest workspaces", &e))?;

    let mut out = BTreeSet::new();
    for row in rows {
        let ws: String = row
            .try_get("workspace_id")
            .map_err(|e| map_sqlx_err("read discovered workspace_id", &e))?;
        out.insert(ws);
    }
    Ok(out)
}

async fn pg_discover_user_manifest_workspaces<'e, E>(
    executor: E,
    user_id: &UserId,
) -> Result<BTreeSet<String>, ServerError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows = sqlx::query(
        "SELECT DISTINCT r.workspace_id \
         FROM wrapped_key_envelopes e \
         JOIN opaque_resources r \
           ON r.workspace_id = e.workspace_id \
          AND r.resource_id = e.resource_id \
         WHERE e.recipient_user_id = $1 \
           AND r.resource_id IN ($2, $3) \
           AND e.key_version = r.current_key_version \
         ORDER BY r.workspace_id ASC",
    )
    .bind(user_id.as_str())
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_err("discover user affected manifest workspaces", &e))?;

    let mut out = BTreeSet::new();
    for row in rows {
        let ws: String = row
            .try_get("workspace_id")
            .map_err(|e| map_sqlx_err("read discovered workspace_id", &e))?;
        out.insert(ws);
    }
    Ok(out)
}

async fn pg_discover_devices_manifest_workspaces<'e, E>(
    executor: E,
    device_ids: &[String],
) -> Result<BTreeSet<String>, ServerError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    if device_ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let rows = sqlx::query(
        "SELECT DISTINCT r.workspace_id \
         FROM wrapped_key_envelopes e \
         JOIN opaque_resources r \
           ON r.workspace_id = e.workspace_id \
          AND r.resource_id = e.resource_id \
         WHERE e.recipient_device_id = ANY($1) \
           AND r.resource_id IN ($2, $3) \
           AND e.key_version = r.current_key_version \
         ORDER BY r.workspace_id ASC",
    )
    .bind(device_ids)
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .fetch_all(executor)
    .await
    .map_err(|e| map_sqlx_err("discover devices affected manifest workspaces", &e))?;

    let mut out = BTreeSet::new();
    for row in rows {
        let ws: String = row
            .try_get("workspace_id")
            .map_err(|e| map_sqlx_err("read discovered workspace_id", &e))?;
        out.insert(ws);
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
async fn pg_verify_and_insert_wkek_commitment_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    target_wk_version: u32,
    active_envelopes: &[WrappedKeyEnvelopeRecord],
    locked_devices_by_id: &HashMap<String, DevicePublicKeyRecord>,
    submission: &WkekCommitmentSubmission,
) -> Result<WkekEpochCommitmentRecord, ServerError> {
    let c = &submission.commitment;
    if c.workspace_id != workspace_id.as_str() {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "WKEK commitment workspace_id does not match target workspace".to_owned(),
        });
    }
    if c.signer_user_id != submission.caller_user_id.as_str() {
        return Err(ServerError::Forbidden(
            "WKEK commitment signer_user_id must match authenticated caller".to_owned(),
        ));
    }
    if c.wk_version != target_wk_version {
        return Err(ServerError::Conflict {
            code: "WKEK_COMMITMENT_CONFLICT",
            message: format!(
                "WKEK commitment wk_version {} does not match target manifest key_version {target_wk_version}",
                c.wk_version
            ),
        });
    }

    let target_wk_i32 = u32_to_pg_i32(c.wk_version, "wk_version")?;
    let already_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
           SELECT 1 FROM workspace_wkek_epoch_commitments \
           WHERE workspace_id = $1 AND wk_version = $2 \
         )",
    )
    .bind(workspace_id.as_str())
    .bind(target_wk_i32)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("check existing wkek epoch commitment", &e))?;
    if already_exists {
        return Err(ServerError::Conflict {
            code: "WKEK_COMMITMENT_CONFLICT",
            message: format!(
                "a WKEK epoch commitment already exists for workspace `{workspace_id}` wk_version {}",
                c.wk_version
            ),
        });
    }

    let genesis_auth_row = sqlx::query(
        "SELECT genesis_wk_version FROM workspace_authority_statements \
         WHERE workspace_id = $1 AND authority_seq = 1",
    )
    .bind(workspace_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch genesis workspace authority statement", &e))?
    .ok_or_else(|| ServerError::Conflict {
        code: "SIGNED_AUTHORITY_REQUIRED",
        message: "workspace must have a signed authority chain before committing WKEK epochs"
            .to_owned(),
    })?;
    let genesis_wk_version = pg_i32_to_u32(
        genesis_auth_row
            .try_get("genesis_wk_version")
            .map_err(|e| map_sqlx_err("read genesis_wk_version", &e))?,
        "genesis_wk_version",
    )?;

    let auth_seq_i64 = u64_to_pg_i64(c.authority_seq, "authority_seq")?;
    let auth_row = sqlx::query(
        "SELECT workspace_id, authority_seq, genesis_wk_version, prev_hash, \
                authority_statement_hash, signer_user_id, canonical_payload, \
                signature_algorithm, signature, pq_signature, issued_at, recorded_at \
         FROM workspace_authority_statements \
         WHERE workspace_id = $1 AND authority_seq = $2",
    )
    .bind(workspace_id.as_str())
    .bind(auth_seq_i64)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch referenced workspace authority statement", &e))?
    .ok_or_else(|| ServerError::BadRequest {
        code: "WKEK_COMMITMENT_INVALID",
        message: format!(
            "referenced workspace authority_seq {} not found",
            c.authority_seq
        ),
    })?;
    let authority_rec = parse_workspace_authority_statement_row(&auth_row)?;
    let authority_stmt = authority_rec.to_statement()?;

    let latest_auth_row = sqlx::query(
        "SELECT workspace_id, authority_seq, genesis_wk_version, prev_hash, \
                authority_statement_hash, signer_user_id, canonical_payload, \
                signature_algorithm, signature, pq_signature, issued_at, recorded_at \
         FROM workspace_authority_statements \
         WHERE workspace_id = $1 \
         ORDER BY authority_seq DESC \
         LIMIT 1",
    )
    .bind(workspace_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch latest workspace authority statement", &e))?
    .ok_or_else(|| ServerError::Conflict {
        code: "SIGNED_AUTHORITY_REQUIRED",
        message: "workspace must have a signed authority chain before committing WKEK epochs"
            .to_owned(),
    })?;
    let latest_authority_stmt =
        parse_workspace_authority_statement_row(&latest_auth_row)?.to_statement()?;

    // Non-locking SELECT of signer's active root identity (zero new row locks, zero 40P01 risk).
    let signer_root_row = sqlx::query(
        "SELECT user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at \
         FROM account_root_identities \
         WHERE user_id = $1",
    )
    .bind(&c.signer_user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch signer account_root_identities", &e))?;
    let signer_root = signer_root_row
        .as_ref()
        .map(parse_account_root_identity_row)
        .transpose()?;

    let (signer_roster_at_seq, signer_latest_roster, signer_db_device) = if c.signer_roster_seq >= 1
    {
        let signer_gen_i64 = u64_to_pg_i64(c.signer_root_generation, "signer_root_generation")?;
        let signer_seq_i64 = u64_to_pg_i64(c.signer_roster_seq, "signer_roster_seq")?;

        let roster_row = sqlx::query(
            "SELECT user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                    canonical_payload, signature_algorithm, signature, pq_signature, \
                    issued_at, recorded_at \
             FROM device_roster_statements \
             WHERE user_id = $1 AND root_generation = $2 AND roster_seq = $3",
        )
        .bind(&c.signer_user_id)
        .bind(signer_gen_i64)
        .bind(signer_seq_i64)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_sqlx_err("fetch signer device roster at seq", &e))?;
        let roster_at_seq = match roster_row.as_ref() {
            Some(row) => Some(parse_device_roster_statement_row(row)?.to_statement()?),
            None => None,
        };

        let latest_row = sqlx::query(
            "SELECT user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                    canonical_payload, signature_algorithm, signature, pq_signature, \
                    issued_at, recorded_at \
             FROM device_roster_statements \
             WHERE user_id = $1 AND root_generation = $2 \
             ORDER BY roster_seq DESC \
             LIMIT 1",
        )
        .bind(&c.signer_user_id)
        .bind(signer_gen_i64)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_sqlx_err("fetch signer latest device roster", &e))?;
        let latest_roster = match latest_row.as_ref() {
            Some(row) => Some(parse_device_roster_statement_row(row)?.to_statement()?),
            None => None,
        };

        let db_dev = c
            .signer_device_id
            .as_deref()
            .and_then(|id| locked_devices_by_id.get(id));
        (roster_at_seq, latest_roster, db_dev)
    } else {
        (None, None, None)
    };

    let signer_vk = resolve_wkek_commitment_signer_vk(
        c,
        submission.caller_device_id.as_ref(),
        &authority_stmt,
        &authority_rec.authority_statement_hash,
        &latest_authority_stmt,
        signer_root.as_ref(),
        signer_roster_at_seq.as_ref(),
        signer_latest_roster.as_ref(),
        signer_db_device,
    )?;

    let prev_row = sqlx::query(
        "SELECT workspace_id, wk_version, prev_commitment_hash, commitment_hash, \
                authority_seq, authority_statement_hash, wkek_key_commitment, \
                recipient_devices_hash, wrap_posture, payload_cipher_suite, \
                signer_user_id, signer_root_generation, signer_roster_seq, signer_device_id, \
                canonical_payload, signature_algorithm, signature, pq_signature, \
                issued_at, recorded_at \
         FROM workspace_wkek_epoch_commitments \
         WHERE workspace_id = $1 \
         ORDER BY wk_version DESC \
         LIMIT 1",
    )
    .bind(workspace_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch previous wkek epoch commitment", &e))?;
    let prev_commitment = match prev_row.as_ref() {
        Some(row) => Some(parse_wkek_epoch_commitment_row(row)?.to_commitment()?),
        None => None,
    };

    let computed_hash = verify_wkek_epoch_commitment_transition(
        genesis_wk_version,
        prev_commitment.as_ref(),
        c,
        &signer_vk,
    )
    .map_err(map_wkek_crypto_err)?;
    if !ct_eq_32(&computed_hash, &submission.commitment_hash) {
        return Err(ServerError::Internal(
            "WKEK commitment hash mismatch".to_owned(),
        ));
    }

    verify_wkek_commitment_envelope_binding(
        c,
        active_envelopes,
        locked_devices_by_id,
        submission.require_strict_pq,
    )?;

    let issued_at =
        DateTime::from_timestamp(c.issued_at, 0).ok_or_else(|| ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "issued_at timestamp out of range".to_owned(),
        })?;
    let signer_gen_i64 = u64_to_pg_i64(c.signer_root_generation, "signer_root_generation")?;
    let signer_seq_i64 = u64_to_pg_i64(c.signer_roster_seq, "signer_roster_seq")?;
    let signer_dev_opt = c.signer_device_id.as_deref();
    let sig_bytes = *c.signature.as_bytes();

    let inserted = sqlx::query(
        "INSERT INTO workspace_wkek_epoch_commitments \
         (workspace_id, wk_version, prev_commitment_hash, commitment_hash, \
          authority_seq, authority_statement_hash, wkek_key_commitment, \
          recipient_devices_hash, wrap_posture, payload_cipher_suite, \
          signer_user_id, signer_root_generation, signer_roster_seq, signer_device_id, \
          canonical_payload, signature_algorithm, signature, pq_signature, \
          issued_at, recorded_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) \
         RETURNING workspace_id, wk_version, prev_commitment_hash, commitment_hash, \
                   authority_seq, authority_statement_hash, wkek_key_commitment, \
                   recipient_devices_hash, wrap_posture, payload_cipher_suite, \
                   signer_user_id, signer_root_generation, signer_roster_seq, signer_device_id, \
                   canonical_payload, signature_algorithm, signature, pq_signature, \
                   issued_at, recorded_at",
    )
    .bind(workspace_id.as_str())
    .bind(target_wk_i32)
    .bind(c.prev_commitment_hash.as_slice())
    .bind(submission.commitment_hash.as_slice())
    .bind(auth_seq_i64)
    .bind(c.authority_statement_hash.as_slice())
    .bind(c.wkek_key_commitment.as_slice())
    .bind(c.recipient_devices_hash.as_slice())
    .bind(c.wrap_posture.as_str())
    .bind(c.payload_cipher_suite.as_str())
    .bind(submission.caller_user_id.as_str())
    .bind(signer_gen_i64)
    .bind(signer_seq_i64)
    .bind(signer_dev_opt)
    .bind(&submission.canonical_payload)
    .bind(c.signature_algorithm.as_str())
    .bind(sig_bytes.as_slice())
    .bind(c.pq_signature.as_deref())
    .bind(issued_at)
    .bind(submission.now)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            ServerError::Conflict {
                code: "WKEK_COMMITMENT_CONFLICT",
                message: "a WKEK epoch commitment already exists for this workspace and version"
                    .to_owned(),
            }
        } else {
            map_sqlx_err("insert workspace_wkek_epoch_commitments", &err)
        }
    })?;

    parse_wkek_epoch_commitment_row(&inserted)
}

/// Level 3b helper: locks `accounts` in deterministic `user_id ASC` order `FOR SHARE` and returns
/// their [`AccountStatus`] map so callers can check active status without a second lock query.
async fn pg_lock_accounts_status_for_share_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_ids: &[String],
    context: &'static str,
) -> Result<HashMap<String, AccountStatus>, ServerError> {
    if user_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        "SELECT user_id, status \
         FROM accounts \
         WHERE user_id = ANY($1) \
         ORDER BY user_id ASC \
         FOR SHARE",
    )
    .bind(user_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err(context, &e))?;

    let mut statuses = HashMap::with_capacity(rows.len());
    for row in rows {
        let uid: String = row
            .try_get("user_id")
            .map_err(|e| map_sqlx_err("read locked account user_id", &e))?;
        let raw_status: String = row
            .try_get("status")
            .map_err(|e| map_sqlx_err("read locked account status", &e))?;
        statuses.insert(uid, AccountStatus::from_db_str(&raw_status)?);
    }
    Ok(statuses)
}

fn pg_ensure_signer_account_active(
    statuses: &HashMap<String, AccountStatus>,
    signer_user_id: &UserId,
) -> Result<(), ServerError> {
    let status = statuses
        .get(signer_user_id.as_str())
        .ok_or_else(|| ServerError::NotFound("signer account not found".to_owned()))?;
    if *status != AccountStatus::Active {
        return Err(ServerError::AccountInactive { status: *status });
    }
    Ok(())
}

/// Level 4 helper: locks `device_public_keys` in deterministic `device_id ASC` order `FOR SHARE`.
async fn pg_lock_devices_for_share_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    device_ids: &[String],
    context: &'static str,
) -> Result<HashMap<String, DevicePublicKeyRecord>, ServerError> {
    if device_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
         FROM device_public_keys \
         WHERE device_id = ANY($1) \
         ORDER BY device_id ASC \
         FOR SHARE",
    )
    .bind(device_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err(context, &e))?;

    let mut locked = HashMap::with_capacity(rows.len());
    for r in &rows {
        let rec = parse_device_key_row(r)?;
        locked.insert(rec.device_id.as_str().to_owned(), rec);
    }
    Ok(locked)
}

/// Level 5 helper: verifies a `BlobFreshnessCommitment` against `workspace_authority_statements`,
/// `account_root_identities`, `device_roster_statements`, and the L4-locked `signer_db_device`
/// using strictly non-locking `SELECT` queries (zero additional locks acquired).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn pg_verify_blob_commitment_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    key_version: u32,
    blob_id: &BlobId,
    prev_blob_sha256: [u8; 32],
    submission: &BlobCommitmentSubmission,
    require_admin_or_owner: bool,
    signer_db_device: Option<&DevicePublicKeyRecord>,
) -> Result<(), ServerError> {
    let latest_auth_row = sqlx::query(
        "SELECT workspace_id, authority_seq, genesis_wk_version, prev_hash, \
                authority_statement_hash, signer_user_id, canonical_payload, \
                signature_algorithm, signature, pq_signature, issued_at, recorded_at \
         FROM workspace_authority_statements \
         WHERE workspace_id = $1 \
         ORDER BY authority_seq DESC \
         LIMIT 1",
    )
    .bind(workspace_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch latest workspace authority statement", &e))?
    .ok_or_else(|| ServerError::Conflict {
        code: "SIGNED_AUTHORITY_REQUIRED",
        message: "workspace must have a signed authority chain before committing blob freshness"
            .to_owned(),
    })?;
    let latest_authority_rec = parse_workspace_authority_statement_row(&latest_auth_row)?;
    let latest_authority_stmt = latest_authority_rec.to_statement()?;

    let auth_seq_i64 =
        blob_commitment_u64_to_pg_i64(submission.authority_seq, "commitment_authority_seq")?;
    let authority_stmt = if latest_authority_rec.authority_seq == submission.authority_seq {
        latest_authority_stmt.clone()
    } else {
        let auth_row = sqlx::query(
            "SELECT workspace_id, authority_seq, genesis_wk_version, prev_hash, \
                    authority_statement_hash, signer_user_id, canonical_payload, \
                    signature_algorithm, signature, pq_signature, issued_at, recorded_at \
             FROM workspace_authority_statements \
             WHERE workspace_id = $1 AND authority_seq = $2",
        )
        .bind(workspace_id.as_str())
        .bind(auth_seq_i64)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_sqlx_err("fetch referenced workspace authority statement", &e))?
        .ok_or_else(|| ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: format!(
                "referenced workspace authority_seq {} not found",
                submission.authority_seq
            ),
        })?;
        parse_workspace_authority_statement_row(&auth_row)?.to_statement()?
    };

    let signer_root_row = sqlx::query(
        "SELECT user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at \
         FROM account_root_identities \
         WHERE user_id = $1",
    )
    .bind(submission.signer_user_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch signer account_root_identities", &e))?;
    let signer_root = signer_root_row
        .as_ref()
        .map(parse_account_root_identity_row)
        .transpose()?;

    let signer_gen_i64 = blob_commitment_u64_to_pg_i64(
        submission.signer_root_generation,
        "commitment_signer_root_generation",
    )?;
    let signer_seq_i64 = blob_commitment_u64_to_pg_i64(
        submission.signer_roster_seq,
        "commitment_signer_roster_seq",
    )?;

    let roster_row = sqlx::query(
        "SELECT user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                canonical_payload, signature_algorithm, signature, pq_signature, \
                issued_at, recorded_at \
         FROM device_roster_statements \
         WHERE user_id = $1 AND root_generation = $2 AND roster_seq = $3",
    )
    .bind(submission.signer_user_id.as_str())
    .bind(signer_gen_i64)
    .bind(signer_seq_i64)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch signer device roster at seq", &e))?;
    let signer_roster_at_seq = match roster_row.as_ref() {
        Some(row) => Some(parse_device_roster_statement_row(row)?.to_statement()?),
        None => None,
    };

    let latest_roster_row = sqlx::query(
        "SELECT user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                canonical_payload, signature_algorithm, signature, pq_signature, \
                issued_at, recorded_at \
         FROM device_roster_statements \
         WHERE user_id = $1 AND root_generation = $2 \
         ORDER BY roster_seq DESC \
         LIMIT 1",
    )
    .bind(submission.signer_user_id.as_str())
    .bind(signer_gen_i64)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("fetch signer latest device roster", &e))?;
    let signer_latest_roster = match latest_roster_row.as_ref() {
        Some(row) => Some(parse_device_roster_statement_row(row)?.to_statement()?),
        None => None,
    };

    verify_blob_commitment_cryptographic_binding(
        workspace_id,
        resource_id,
        key_version,
        blob_id,
        prev_blob_sha256,
        submission,
        require_admin_or_owner,
        &authority_stmt,
        &latest_authority_stmt,
        signer_root.as_ref(),
        signer_roster_at_seq.as_ref(),
        signer_latest_roster.as_ref(),
        signer_db_device,
    )
}

/// Level 5 helper: atomically updates the 11 Migration `0013` commitment columns on an already
/// X-locked `opaque_resources` row (strictly AFTER L3b `accounts` and L4 `device_public_keys`
/// locks are already held, so implicit FK checks acquire zero new locks).
async fn pg_apply_blob_commitment_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    prev_blob_sha256: [u8; 32],
    submission: &BlobCommitmentSubmission,
) -> Result<OpaqueResourceRecord, ServerError> {
    let rev_i64 = blob_commitment_u64_to_pg_i64(submission.revision, "current_revision")?;
    let auth_seq_i64 =
        blob_commitment_u64_to_pg_i64(submission.authority_seq, "commitment_authority_seq")?;
    let root_gen_i64 = blob_commitment_u64_to_pg_i64(
        submission.signer_root_generation,
        "commitment_signer_root_generation",
    )?;
    let roster_seq_i64 = blob_commitment_u64_to_pg_i64(
        submission.signer_roster_seq,
        "commitment_signer_roster_seq",
    )?;
    let updated_row = sqlx::query(concat!(
        "UPDATE opaque_resources \
         SET current_blob_sha256 = $3, prev_blob_sha256 = $4, current_revision = $5, \
             commitment_authority_seq = $6, commitment_signer_user_id = $7, \
             commitment_signer_root_generation = $8, commitment_signer_roster_seq = $9, \
             commitment_signer_device_id = $10, commitment_signature_algorithm = $11, \
             commitment_signature = $12, commitment_pq_signature = $13 \
         WHERE workspace_id = $1 AND resource_id = $2 \
         RETURNING ",
        opaque_resource_select_cols!()
    ))
    .bind(workspace_id.as_str())
    .bind(resource_id.as_str())
    .bind(submission.blob_sha256.as_slice())
    .bind(prev_blob_sha256.as_slice())
    .bind(rev_i64)
    .bind(auth_seq_i64)
    .bind(submission.signer_user_id.as_str())
    .bind(root_gen_i64)
    .bind(roster_seq_i64)
    .bind(submission.signer_device_id.as_str())
    .bind(submission.signature_algorithm.as_str())
    .bind(submission.signature.as_slice())
    .bind(submission.pq_signature.as_deref())
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("apply opaque_resources blob commitment", &e))?;

    parse_opaque_resource_row(&updated_row)
}

async fn pg_ensure_wkek_pq_hybrid_only_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    wk_version: u32,
) -> Result<(), ServerError> {
    let wk_ver_i32 = u32_to_pg_i32(wk_version, "wk_version")?;
    let row = sqlx::query(
        "SELECT \
           COALESCE(BOOL_OR(status = 'active' AND revoked_at IS NULL AND wrap_algorithm LIKE 'x25519-mlkem768-%'), FALSE) AS has_active_pq_hybrid, \
           COALESCE(BOOL_OR(wrap_algorithm NOT LIKE 'x25519-mlkem768-%'), FALSE) AS has_any_classical \
         FROM wrapped_key_envelopes \
         WHERE workspace_id = $1 \
           AND resource_id IN ($2, $3) \
           AND key_version = $4",
    )
    .bind(workspace_id.as_str())
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(wk_ver_i32)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("check manifest WKEK PQ hybrid exclusivity", &e))?;

    let has_active_pq_hybrid: bool = row
        .try_get("has_active_pq_hybrid")
        .map_err(|e| map_sqlx_err("read has_active_pq_hybrid", &e))?;
    let has_any_classical: bool = row
        .try_get("has_any_classical")
        .map_err(|e| map_sqlx_err("read has_any_classical", &e))?;

    if has_any_classical {
        return Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            message: format!(
                "workspace `{workspace_id}` WKEK v{wk_version} has classical key envelopes (active or previously revoked, leaving this WKEK version exposed to HNDL); rotate the workspace key (`veil workspace rotate-wkek`) to a fresh Post-Quantum Hybrid `x25519-mlkem768` version before writing team-pool documents"
            ),
        });
    }
    if !has_active_pq_hybrid {
        return Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            message: format!(
                "workspace `{workspace_id}` WKEK v{wk_version} has no active Post-Quantum Hybrid `x25519-mlkem768` key envelopes; rotate the workspace key (`veil workspace rotate-wkek`) before writing team-pool documents"
            ),
        });
    }
    Ok(())
}

async fn pg_ensure_no_conflicting_manifest_alias_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
) -> Result<(), ServerError> {
    if let Some(other) = other_manifest_alias(resource_id.as_str()) {
        let exists = sqlx::query(
            "SELECT 1 FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(workspace_id.as_str())
        .bind(other)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_sqlx_err("check conflicting manifest alias", &e))?
        .is_some();
        if exists {
            return Err(ServerError::Conflict {
                code: "WORKSPACE_MANIFEST_ALREADY_EXISTS",
                message: format!(
                    "a workspace manifest resource (`{other}`) already exists for this workspace"
                ),
            });
        }
    }
    Ok(())
}

async fn pg_ensure_not_team_pool_version_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    key_version: u32,
) -> Result<(), ServerError> {
    let ver_i32 = u32_to_pg_i32(key_version, "key_version")?;
    let has_wwd_for_version = sqlx::query(
        "SELECT 1 FROM workspace_wrapped_deks \
         WHERE workspace_id = $1 AND resource_id = $2 AND key_version = $3 \
         LIMIT 1",
    )
    .bind(workspace_id.as_str())
    .bind(resource_id.as_str())
    .bind(ver_i32)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("check workspace_wrapped_dek share conflict", &e))?
    .is_some();
    if has_wwd_for_version {
        return Err(ServerError::Conflict {
            code: "TEAM_POOL_RESOURCE_SHARE_CONFLICT",
            message: "cannot add per-device envelopes to a team-pool workspace_wrapped_dek resource version; onboard teammates via workspace WKEK or rotate to restricted mode"
                .to_owned(),
        });
    }
    Ok(())
}

#[async_trait]
#[allow(clippy::too_many_lines)]
impl KeyVaultStore for PostgresKeyVaultStore {
    async fn register_device_key(
        &self,
        mut record: DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        validate_device_record(&record)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin register_device_key tx", &e))?;

        // Serialize per-user device quota and root-identity status checks against the owning account row.
        sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE")
            .bind(record.user_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock account for register_device_key", &e))?;

        // ADR-005 §3.1.3 / #124: Once `account_root_identities` exists for `user_id`,
        // all new enrollments MUST carry an Ed25519 DPoP key and enter `pending_approval`
        // atomically under the Level 3b `accounts` lock.
        let has_root: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM account_root_identities WHERE user_id = $1)",
        )
        .bind(record.user_id.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("check account_root_identities for register_device_key", &e))?;
        if has_root {
            if record.public_key_ed25519.is_none() {
                return Err(ServerError::DpopProofMissing);
            }
            if record.status == DeviceKeyStatus::Active {
                record.status = DeviceKeyStatus::PendingApproval;
            }
        }

        // Enforce per-user device quota BEFORE checking duplicate device_id so callers
        // at quota cannot probe whether an arbitrary foreign device_id exists.
        let count_row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS cnt FROM device_public_keys WHERE user_id = $1",
        )
        .bind(record.user_id.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("count user devices", &e))?;
        let user_device_count: i64 = count_row
            .try_get("cnt")
            .map_err(|e| map_sqlx_err("read user device count", &e))?;
        let max_devices_i64 = i64::try_from(self.max_devices_per_user).unwrap_or(i64::MAX);
        if user_device_count >= max_devices_i64 {
            return Err(ServerError::Conflict {
                code: "DEVICE_QUOTA_EXCEEDED",
                message: format!(
                    "account has reached the maximum of {} registered devices",
                    self.max_devices_per_user
                ),
            });
        }

        let inserted = sqlx::query(
            "INSERT INTO device_public_keys \
             (device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (device_id) DO NOTHING \
             RETURNING device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at",
        )
        .bind(record.device_id.as_str())
        .bind(record.user_id.as_str())
        .bind(record.public_key_x25519.as_slice())
        .bind(record.public_key_mlkem768.as_deref())
        .bind(record.public_key_ed25519.as_ref().map(<[u8; ED25519_PUBLIC_KEY_LEN]>::as_slice))
        .bind(record.algorithm.as_db_str())
        .bind(record.trust_posture.as_db_str())
        .bind(record.hardware_isolation_posture.as_db_str())
        .bind(record.label.as_deref())
        .bind(record.status.as_db_str())
        .bind(record.enrolled_at)
        .bind(record.revoked_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("insert device_public_keys", &e))?;

        if let Some(row) = inserted {
            let parsed = parse_device_key_row(&row)?;
            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit register_device_key tx", &e))?;
            return Ok(parsed);
        }

        // Normalize own-duplicate and foreign-duplicate conflicts identically so callers
        // cannot distinguish foreign device ownership from duplicate registration.
        Err(ServerError::Conflict {
            code: "DEVICE_ID_CONFLICT",
            message: "device_id is already registered".to_owned(),
        })
    }

    async fn find_device_key(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<DevicePublicKeyRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                    algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
             FROM device_public_keys WHERE device_id = $1",
        )
        .bind(device_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_device_key", &e))?;

        row.as_ref().map(parse_device_key_row).transpose()
    }

    async fn list_user_devices(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<DevicePublicKeyRecord>, ServerError> {
        let rows = sqlx::query(
            "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                    algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
             FROM device_public_keys WHERE user_id = $1 \
             ORDER BY enrolled_at ASC, device_id ASC",
        )
        .bind(user_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_user_devices", &e))?;

        rows.iter().map(parse_device_key_row).collect()
    }

    async fn list_user_devices_paginated(
        &self,
        user_id: &UserId,
        active_only: bool,
        limit: u32,
        offset: u64,
    ) -> Result<DeviceListPage, ServerError> {
        let offset_i64 = i64::try_from(offset).map_err(|_| ServerError::BadRequest {
            code: "INVALID_PAGINATION",
            message: "offset out of range".to_owned(),
        })?;
        let effective_limit = limit.clamp(1, MAX_DEVICE_LIST_LIMIT);
        let fetch_limit = i64::from(effective_limit) + 1;

        let rows = sqlx::query(
            "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                    algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
             FROM device_public_keys \
             WHERE user_id = $1 \
               AND ($2 = FALSE OR status = 'active') \
             ORDER BY enrolled_at ASC, device_id ASC \
             LIMIT $3 OFFSET $4",
        )
        .bind(user_id.as_str())
        .bind(active_only)
        .bind(fetch_limit)
        .bind(offset_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_user_devices_paginated", &e))?;

        let mut devices: Vec<DevicePublicKeyRecord> = rows
            .iter()
            .map(parse_device_key_row)
            .collect::<Result<_, _>>()?;
        let effective_usize = usize::try_from(effective_limit).unwrap_or(1);
        let has_more = devices.len() > effective_usize;
        if has_more {
            devices.truncate(effective_usize);
        }
        let next_offset = has_more.then(|| offset.saturating_add(devices.len() as u64));

        Ok(DeviceListPage {
            devices,
            has_more,
            next_offset,
        })
    }

    async fn summarize_user_active_dpop_devices(
        &self,
        user_id: &UserId,
    ) -> Result<AccountDpopDeviceSummary, ServerError> {
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS active_devices, \
                    COUNT(public_key_ed25519)::BIGINT AS active_ed25519_devices \
             FROM device_public_keys \
             WHERE user_id = $1 AND status = 'active'",
        )
        .bind(user_id.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("summarize_user_active_dpop_devices", &e))?;

        let active_devices_i64: i64 = row
            .try_get("active_devices")
            .map_err(|e| map_sqlx_err("read active_devices count", &e))?;
        let active_ed25519_i64: i64 = row
            .try_get("active_ed25519_devices")
            .map_err(|e| map_sqlx_err("read active_ed25519_devices count", &e))?;

        Ok(AccountDpopDeviceSummary {
            active_devices: usize::try_from(active_devices_i64).unwrap_or(0),
            active_ed25519_devices: usize::try_from(active_ed25519_i64).unwrap_or(0),
        })
    }

    async fn update_device_trust_posture(
        &self,
        device_id: &DeviceId,
        trust_posture: DeviceTrustPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin update_device_trust_posture tx", &e))?;

        let existing =
            sqlx::query("SELECT status FROM device_public_keys WHERE device_id = $1 FOR UPDATE")
                .bind(device_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("lock device for posture update", &e))?
                .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;

        let raw_status: String = existing
            .try_get("status")
            .map_err(|e| map_sqlx_err("read device status", &e))?;
        if DeviceKeyStatus::from_db_str(&raw_status)? != DeviceKeyStatus::Active {
            return Err(ServerError::Conflict {
                code: "DEVICE_KEY_REVOKED",
                message: "cannot update trust posture of a revoked device".to_owned(),
            });
        }

        let row = sqlx::query(
            "UPDATE device_public_keys SET trust_posture = $2 \
             WHERE device_id = $1 \
             RETURNING device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                       algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at",
        )
        .bind(device_id.as_str())
        .bind(trust_posture.as_db_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("update device trust_posture", &e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit update_device_trust_posture tx", &e))?;

        parse_device_key_row(&row)
    }

    async fn update_device_hardware_isolation_posture(
        &self,
        device_id: &DeviceId,
        hardware_isolation_posture: HardwareIsolationPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        let mut tx =
            self.pool.begin().await.map_err(|e| {
                map_sqlx_err("begin update_device_hardware_isolation_posture tx", &e)
            })?;

        let existing =
            sqlx::query("SELECT status FROM device_public_keys WHERE device_id = $1 FOR UPDATE")
                .bind(device_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("lock device for hardware posture update", &e))?
                .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;

        let raw_status: String = existing
            .try_get("status")
            .map_err(|e| map_sqlx_err("read device status", &e))?;
        if DeviceKeyStatus::from_db_str(&raw_status)? != DeviceKeyStatus::Active {
            return Err(ServerError::Conflict {
                code: "DEVICE_KEY_REVOKED",
                message: "cannot update hardware isolation posture of a revoked device".to_owned(),
            });
        }

        let row = sqlx::query(
            "UPDATE device_public_keys SET hardware_isolation_posture = $2 \
             WHERE device_id = $1 \
             RETURNING device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                       algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at",
        )
        .bind(device_id.as_str())
        .bind(hardware_isolation_posture.as_db_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("update device hardware_isolation_posture", &e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit update_device_hardware_isolation_posture tx", &e))?;

        parse_device_key_row(&row)
    }

    async fn revoke_device_key(
        &self,
        device_id: &DeviceId,
        now: DateTime<Utc>,
    ) -> Result<DeviceRevocationResult, ServerError> {
        // Unlocked lookup to resolve the immutable owning `user_id` BEFORE acquiring any
        // row locks so the transaction obeys ADR-005 §3.4.1 global lock order strictly:
        // Level 2 (manifests ws ASC FOR UPDATE) -> Level 3b (`accounts FOR SHARE`)
        // -> Level 4 (`device_public_keys FOR UPDATE`) -> Level 5 (`sessions` -> `step_up_assertions` -> `wrapped_key_envelopes`).
        let owner_row = sqlx::query("SELECT user_id FROM device_public_keys WHERE device_id = $1")
            .bind(device_id.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_sqlx_err("lookup device owner for revoke", &e))?
            .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;
        let owner_user_id: String = owner_row
            .try_get("user_id")
            .map_err(|e| map_sqlx_err("read device owner user_id", &e))?;

        let mut locked_ws_ids =
            pg_discover_device_manifest_workspaces(&self.pool, device_id).await?;

        for _attempt in 0..MAX_STALE_WKEK_DISCOVERY_RETRIES {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_sqlx_err("begin revoke_device_key tx", &e))?;

            // Level 2: Lock candidate workspace manifests strictly in `workspace_id ASC` order.
            let lock_vec: Vec<String> = locked_ws_ids.iter().cloned().collect();
            pg_lock_workspace_manifests_for_update_tx(&mut tx, &lock_vec).await?;

            // Level 3b: Serialize against account-level mutations (`register_device_key`,
            // `rotate_password_hash`, `set_account_status`, `revoke_all_user_keys`).
            sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1 FOR SHARE")
                .bind(&owner_user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("lock account FOR SHARE for revoke_device_key", &e))?;

            // Level 4: Lock target device row exclusively.
            let existing = sqlx::query(
                "SELECT user_id, status, revoked_at FROM device_public_keys \
                 WHERE device_id = $1 FOR UPDATE",
            )
            .bind(device_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock device_public_keys", &e))?
            .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;

            let raw_user: String = existing
                .try_get("user_id")
                .map_err(|e| map_sqlx_err("read device user_id", &e))?;
            let raw_status: String = existing
                .try_get("status")
                .map_err(|e| map_sqlx_err("read device status", &e))?;
            let prev_revoked_at: Option<DateTime<Utc>> = existing
                .try_get("revoked_at")
                .map_err(|e| map_sqlx_err("read device revoked_at", &e))?;

            let revoked_at =
                if DeviceKeyStatus::from_db_str(&raw_status)? == DeviceKeyStatus::Revoked {
                    prev_revoked_at.unwrap_or(now)
                } else {
                    sqlx::query(
                        "UPDATE device_public_keys SET status = 'revoked', revoked_at = $2 \
                         WHERE device_id = $1",
                    )
                    .bind(device_id.as_str())
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| map_sqlx_err("revoke device key", &e))?;
                    now
                };

            // Level 5: Revoke bound sessions -> step-up assertions -> wrapped key envelopes
            // (scoped by `user_id` to leverage `idx_sessions_user_id` and avoid full seq-scans).
            sqlx::query(
                "UPDATE sessions SET revoked_at = $2 \
                 WHERE user_id = $3 AND device_id = $1 AND revoked_at IS NULL",
            )
            .bind(device_id.as_str())
            .bind(now)
            .bind(&raw_user)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("cascade-revoke device-bound sessions", &e))?;

            sqlx::query(
                "UPDATE step_up_assertions SET revoked_at = $2 \
                 WHERE session_id IN ( \
                     SELECT session_id FROM sessions WHERE user_id = $3 AND device_id = $1 \
                 ) \
                   AND revoked_at IS NULL",
            )
            .bind(device_id.as_str())
            .bind(now)
            .bind(&raw_user)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("cascade-revoke device-bound step_up_assertions", &e))?;

            let revoked_envelopes = sqlx::query(
                "WITH locked AS MATERIALIZED ( \
                     SELECT envelope_id FROM wrapped_key_envelopes \
                     WHERE recipient_device_id = $1 AND status = 'active' \
                     ORDER BY envelope_id ASC \
                     FOR UPDATE \
                 ) \
                 UPDATE wrapped_key_envelopes e \
                 SET status = 'revoked', revoked_at = $2 \
                 FROM locked \
                 WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
            )
            .bind(device_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("cascade-revoke device envelopes", &e))?
            .rows_affected();

            pg_delete_edit_leases_for_device_tx(&mut tx, device_id).await?;

            // TOCTOU fixed-point re-query (holding Level 4 device='revoked' so no new
            // manifest envelopes can be inserted for this device).
            let discovered_now =
                pg_discover_device_manifest_workspaces(&mut *tx, device_id).await?;
            let missing: Vec<String> = discovered_now.difference(&locked_ws_ids).cloned().collect();
            if !missing.is_empty() {
                tx.rollback()
                    .await
                    .map_err(|e| map_sqlx_err("rollback revoke_device_key retry tx", &e))?;
                locked_ws_ids.extend(missing);
                continue;
            }

            // Mark strictly `discovered_now` (not `locked_ws_ids`, which could include a
            // workspace that already rotated to v+1 without this device before Level 2).
            let affected_vec: Vec<String> = discovered_now.into_iter().collect();
            pg_mark_workspace_manifests_stale_tx(
                &mut tx,
                &affected_vec,
                WKEK_STALE_REASON_DEVICE_REVOKED,
                now,
            )
            .await?;

            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit revoke_device_key tx", &e))?;

            let affected_stale_workspace_ids = affected_vec
                .into_iter()
                .map(|ws| WorkspaceId::new(ws).map_err(ServerError::from))
                .collect::<Result<Vec<_>, _>>()?;

            return Ok(DeviceRevocationResult {
                device_id: device_id.clone(),
                user_id: UserId::new(raw_user)?,
                revoked_at,
                revoked_envelopes,
                affected_stale_workspace_ids,
            });
        }

        Err(ServerError::Conflict {
            code: "CONCURRENT_WORKSPACE_CHURN",
            message: "device revocation exceeded retry limit due to concurrent workspace manifest updates; retry"
                .to_owned(),
        })
    }

    async fn create_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        validate_classification_tags(&resource.classification_tags)?;
        validate_opaque_resource_wkek_state(&resource)?;
        validate_opaque_resource_commitment_state(&resource)?;
        let tags_json = serde_json::to_string(&resource.classification_tags)
            .map_err(|e| ServerError::Internal(format!("serialize classification tags: {e}")))?;
        let ver_i32 = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;
        let rev_i64 = u64_to_pg_i64(resource.current_revision, "current_revision")?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin create_opaque_resource tx", &e))?;

        pg_ensure_no_conflicting_manifest_alias_tx(
            &mut tx,
            &resource.workspace_id,
            &resource.resource_id,
        )
        .await?;

        // Two-step L2/L3 insert with NULL commitment FKs first, then L3b -> L4 -> L5 update when
        // committed, preserving the Global Lock Hierarchy even on direct store calls.
        let row = sqlx::query(concat!(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at, \
              wkek_epoch_status, wkek_stale_reason, wkek_stale_since, current_revision) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12) \
             RETURNING ",
            opaque_resource_select_cols!()
        ))
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.current_blob_id.as_str())
        .bind(ver_i32)
        .bind(&tags_json)
        .bind(resource.created_by.as_str())
        .bind(resource.created_at)
        .bind(resource.updated_at)
        .bind(resource.wkek_epoch_status.as_db_str())
        .bind(resource.wkek_stale_reason.as_deref())
        .bind(resource.wkek_stale_since)
        .bind(rev_i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| map_opaque_resource_insert_err("create_opaque_resource", &err))?;

        let persisted = if let Some(comm) = resource.blob_commitment()? {
            pg_lock_accounts_for_share_tx(
                &mut tx,
                &[comm.signer_user_id.as_str().to_owned()],
                "lock commitment signer account FOR SHARE in create_opaque_resource",
            )
            .await?;
            let _ = pg_lock_devices_for_share_tx(
                &mut tx,
                &[comm.signer_device_id.as_str().to_owned()],
                "lock commitment signer device FOR SHARE in create_opaque_resource",
            )
            .await?;
            let sub = BlobCommitmentSubmission {
                expected_revision: None,
                revision: comm.current_revision,
                blob_sha256: comm.current_blob_sha256,
                authority_seq: comm.authority_seq,
                signer_user_id: comm.signer_user_id,
                signer_root_generation: comm.signer_root_generation,
                signer_roster_seq: comm.signer_roster_seq,
                signer_device_id: comm.signer_device_id,
                signature_algorithm: comm.signature_algorithm,
                signature: comm.signature,
                pq_signature: comm.pq_signature,
            };
            pg_apply_blob_commitment_tx(
                &mut tx,
                &resource.workspace_id,
                &resource.resource_id,
                comm.prev_blob_sha256,
                &sub,
            )
            .await?
        } else {
            parse_opaque_resource_row(&row)?
        };

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit create_opaque_resource tx", &e))?;

        Ok(persisted)
    }

    async fn find_opaque_resource(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<Option<OpaqueResourceRecord>, ServerError> {
        let row = sqlx::query(concat!(
            "SELECT ",
            opaque_resource_select_cols!(),
            " FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2"
        ))
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_opaque_resource", &e))?;

        row.as_ref().map(parse_opaque_resource_row).transpose()
    }

    async fn update_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        validate_classification_tags(&resource.classification_tags)?;
        let tags_json = serde_json::to_string(&resource.classification_tags)
            .map_err(|e| ServerError::Internal(format!("serialize classification tags: {e}")))?;
        let ver_i32 = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin update_opaque_resource tx", &e))?;

        let existing = sqlx::query(
            "SELECT current_key_version FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock opaque_resources", &e))?
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;

        let existing_ver: i32 = existing
            .try_get("current_key_version")
            .map_err(|e| map_sqlx_err("read current_key_version", &e))?;
        if ver_i32 < existing_ver {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_ROLLBACK",
                message: format!("cannot roll back key_version from {existing_ver} to {ver_i32}"),
            });
        }

        // Security invariant: never overwrite `wkek_epoch_status`, `wkek_stale_reason`,
        // `wkek_stale_since`, or blob commitment columns in `update_opaque_resource` — only
        // atomic manifest rotation / `commit_resource_blob` may advance them.
        let row = sqlx::query(concat!(
            "UPDATE opaque_resources \
             SET current_blob_id = $3, current_key_version = $4, \
                 classification_tags_json = $5::jsonb, updated_at = $6 \
             WHERE workspace_id = $1 AND resource_id = $2 \
             RETURNING ",
            opaque_resource_select_cols!()
        ))
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.current_blob_id.as_str())
        .bind(ver_i32)
        .bind(&tags_json)
        .bind(resource.updated_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("update opaque_resources", &e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit update_opaque_resource tx", &e))?;
        parse_opaque_resource_row(&row)
    }

    async fn store_wrapped_envelope(
        &self,
        envelope: WrappedKeyEnvelopeRecord,
    ) -> Result<WrappedKeyEnvelopeRecord, ServerError> {
        let workspace_id = envelope.workspace_id.clone();
        let resource_id = envelope.resource_id.clone();
        let mut stored = self
            .store_wrapped_envelopes_batch(&workspace_id, &resource_id, vec![envelope], true)
            .await?;
        stored.pop().ok_or_else(|| {
            ServerError::Internal("store_wrapped_envelopes_batch returned empty vec".to_owned())
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        let (result, _) = self
            .rotate_resource_keys_with_commitment(
                workspace_id,
                resource_id,
                new_blob_id,
                new_key_version,
                expected_current_key_version,
                new_envelopes,
                strict_pq,
                None,
                false,
                now,
            )
            .await?;
        Ok(result)
    }

    async fn list_wrapped_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        active_only: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        let rows = sqlx::query(
            "SELECT envelope_id, workspace_id, resource_id, recipient_user_id, recipient_device_id, \
                    key_version, wrap_algorithm, payload_cipher_suite, ephemeral_public_key, kem_ciphertext, \
                    nonce, wrapped_key_ciphertext, integrity_tag, aad_context, status, created_at, revoked_at \
             FROM wrapped_key_envelopes \
             WHERE workspace_id = $1 AND resource_id = $2 \
               AND ($3::text IS NULL OR recipient_user_id = $3) \
               AND (NOT $4 OR status = 'active') \
             ORDER BY key_version DESC, envelope_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(recipient_user_id.map(UserId::as_str))
        .bind(active_only)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_wrapped_envelopes", &e))?;

        rows.iter().map(parse_wrapped_envelope_row).collect()
    }

    async fn list_active_envelopes_for_device_version(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: &UserId,
        recipient_device_id: &DeviceId,
        key_version: u32,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        let ver_i32 = u32_to_pg_i32(key_version, "key_version")?;
        let rows = sqlx::query(
            "SELECT envelope_id, workspace_id, resource_id, recipient_user_id, recipient_device_id, \
                    key_version, wrap_algorithm, payload_cipher_suite, ephemeral_public_key, kem_ciphertext, \
                    nonce, wrapped_key_ciphertext, integrity_tag, aad_context, status, created_at, revoked_at \
             FROM wrapped_key_envelopes \
             WHERE workspace_id = $1 \
               AND resource_id = $2 \
               AND recipient_user_id = $3 \
               AND recipient_device_id = $4 \
               AND key_version = $5 \
               AND status = 'active' \
             ORDER BY envelope_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(recipient_user_id.as_str())
        .bind(recipient_device_id.as_str())
        .bind(ver_i32)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_active_envelopes_for_device_version", &e))?;

        rows.iter().map(parse_wrapped_envelope_row).collect()
    }

    async fn summarize_envelope_epoch_posture(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<EpochWrapPosture, ServerError> {
        let ver_i32 = u32_to_pg_i32(key_version, "key_version")?;
        let rows = sqlx::query(
            "SELECT DISTINCT status, wrap_algorithm \
             FROM wrapped_key_envelopes \
             WHERE workspace_id = $1 \
               AND resource_id = $2 \
               AND key_version = $3",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(ver_i32)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("summarize_envelope_epoch_posture", &e))?;

        let mut posture = EpochWrapPosture::default();
        for row in &rows {
            let raw_status: String = row
                .try_get("status")
                .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.status", &e))?;
            let raw_algo: String = row
                .try_get("wrap_algorithm")
                .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.wrap_algorithm", &e))?;
            let status = WrappedEnvelopeStatus::from_db_str(&raw_status)?;
            let wrap_algorithm = parse_wrap_algorithm(&raw_algo)?;
            if !wrap_algorithm.is_hybrid() {
                posture.has_any_classical = true;
            } else if status == WrappedEnvelopeStatus::Active {
                posture.has_active_pq_hybrid = true;
            }
        }
        Ok(posture)
    }

    async fn list_active_epoch_recipient_user_ids(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<Vec<UserId>, ServerError> {
        let ver_i32 = u32_to_pg_i32(key_version, "key_version")?;
        let rows = sqlx::query(
            "SELECT DISTINCT recipient_user_id \
             FROM wrapped_key_envelopes \
             WHERE workspace_id = $1 \
               AND resource_id = $2 \
               AND key_version = $3 \
               AND status = 'active' \
               AND revoked_at IS NULL \
             ORDER BY recipient_user_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(ver_i32)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_active_epoch_recipient_user_ids", &e))?;

        rows.iter()
            .map(|row| {
                let raw_uid: String = row.try_get("recipient_user_id").map_err(|e| {
                    map_sqlx_err("read wrapped_key_envelopes.recipient_user_id", &e)
                })?;
                UserId::new(raw_uid).map_err(ServerError::from)
            })
            .collect()
    }

    async fn list_active_envelope_resources_for_user(
        &self,
        workspace_id: &WorkspaceId,
        recipient_user_id: &UserId,
    ) -> Result<Vec<ResourceId>, ServerError> {
        let rows = sqlx::query(
            "SELECT DISTINCT resource_id \
             FROM wrapped_key_envelopes \
             WHERE workspace_id = $1 \
               AND recipient_user_id = $2 \
               AND status = 'active' \
               AND revoked_at IS NULL \
             ORDER BY resource_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(recipient_user_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_active_envelope_resources_for_user", &e))?;

        rows.iter()
            .map(|row| {
                let raw_rid: String = row
                    .try_get("resource_id")
                    .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.resource_id", &e))?;
                ResourceId::new(raw_rid).map_err(ServerError::from)
            })
            .collect()
    }

    async fn create_resource_with_envelopes(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<(OpaqueResourceRecord, Vec<WrappedKeyEnvelopeRecord>), ServerError> {
        let (res, envs, _) = self
            .create_resource_with_envelopes_and_commitment(resource, envelopes, None, false)
            .await?;
        Ok((res, envs))
    }

    async fn store_wrapped_envelopes_batch(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        enforce_stale_wkek: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        if envelopes.is_empty() {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: "at least one wrapped key envelope is required".to_owned(),
            });
        }
        let mut seen_devices = HashSet::with_capacity(envelopes.len());
        let mut seen_ids = HashSet::with_capacity(envelopes.len());
        for env in &envelopes {
            if env.workspace_id != *workspace_id || env.resource_id != *resource_id {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WRAPPED_ENVELOPE",
                    message: "envelope workspace_id and resource_id must match target resource"
                        .to_owned(),
                });
            }
            if !seen_devices.insert(env.recipient_device_id.as_str().to_owned()) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_VERSION_CONFLICT",
                    message: "duplicate recipient_device_id in share batch".to_owned(),
                });
            }
            if !seen_ids.insert(env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_wrapped_envelope(env)?;
        }
        let mut envelopes = envelopes;
        envelopes.sort_by(|a, b| {
            a.recipient_device_id
                .as_str()
                .cmp(b.recipient_device_id.as_str())
        });

        let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin store_wrapped_envelopes_batch tx", &e))?;

        if is_manifest {
            // Level 1 (ADR-005 §3.4.1, H-2): serialize workspace_roles before Level 2 manifest lock.
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(workspace_role_lock_key(workspace_id))
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err(
                        "acquire workspace role advisory lock for manifest share",
                        &e,
                    )
                })?;
        }

        // Level 2/3: lock resource row FOR SHARE.
        let res_row = sqlx::query(
            "SELECT current_key_version, wkek_epoch_status, wkek_stale_reason \
             FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR SHARE",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("check opaque_resource for share batch", &e))?
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;

        let current_ver = pg_i32_to_u32(
            res_row
                .try_get("current_key_version")
                .map_err(|e| map_sqlx_err("read resource current_key_version", &e))?,
            "current_key_version",
        )?;
        let raw_epoch_status: String = res_row
            .try_get("wkek_epoch_status")
            .map_err(|e| map_sqlx_err("read resource wkek_epoch_status", &e))?;
        let stale_reason: Option<String> = res_row
            .try_get("wkek_stale_reason")
            .map_err(|e| map_sqlx_err("read resource wkek_stale_reason", &e))?;
        pg_ensure_not_team_pool_version_tx(&mut tx, workspace_id, resource_id, current_ver).await?;

        for env in &envelopes {
            if env.key_version < current_ver {
                return Err(ServerError::Conflict {
                    code: "KEY_VERSION_ROLLBACK",
                    message: format!(
                        "envelope key_version {} is older than current resource key_version {current_ver}",
                        env.key_version
                    ),
                });
            }
            if env.key_version > current_ver {
                return Err(ServerError::Conflict {
                    code: "KEY_VERSION_MISMATCH",
                    message: format!(
                        "envelope key_version {} does not match current resource key_version {current_ver}; use rotate_resource_keys to advance versions",
                        env.key_version
                    ),
                });
            }
        }

        if is_manifest {
            // Level 3b (strictly after Level 2 manifest lock, strictly before Level 4 devices).
            let _ =
                pg_verify_manifest_recipients_tx(&mut tx, workspace_id, &envelopes, &[]).await?;
            if enforce_stale_wkek {
                ensure_wkek_epoch_not_stale(
                    workspace_id,
                    WkekEpochStatus::from_db_str(&raw_epoch_status)?,
                    stale_reason.as_deref(),
                )?;
            }
            // ADR-005 §3.2.3: When WkekEpochCommitment[current_ver] commits
            // `wrap_posture == 'strict_pq_hybrid'`, reject any classical wrap on `/share`
            // even when global `VEIL_REQUIRE_PQ_HYBRID_KEM=false`.
            let current_ver_i32 = u32_to_pg_i32(current_ver, "current_key_version")?;
            let maybe_posture: Option<String> = sqlx::query_scalar(
                "SELECT wrap_posture FROM workspace_wkek_epoch_commitments \
                 WHERE workspace_id = $1 AND wk_version = $2",
            )
            .bind(workspace_id.as_str())
            .bind(current_ver_i32)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check wkek commitment wrap_posture on share", &e))?;
            if maybe_posture.as_deref() == Some(WkekWrapPosture::StrictPqHybrid.as_str())
                && envelopes.iter().any(|env| !env.wrap_algorithm.is_hybrid())
            {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: format!(
                        "workspace `{workspace_id}` WKEK epoch {current_ver} commits wrap_posture = `strict_pq_hybrid`; classical wrapping is forbidden"
                    ),
                });
            }
        } else {
            // Level 3b (strictly after Level 3 doc lock, strictly before Level 4 devices).
            let recipient_account_ids: Vec<String> = envelopes
                .iter()
                .map(|env| env.recipient_user_id.as_str().to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            pg_lock_accounts_for_share_tx(
                &mut tx,
                &recipient_account_ids,
                "lock recipient accounts FOR SHARE for non-manifest share batch",
            )
            .await?;
        }

        // Phase 1 (Level 4, strictly `recipient_device_id ASC`, BEFORE any Level 5 insert):
        for env in &envelopes {
            pg_verify_active_device_tx(
                &mut tx,
                &env.recipient_user_id,
                &env.recipient_device_id,
                env.wrap_algorithm,
            )
            .await?;
        }

        // Phase 2 (Level 5, strictly AFTER all Level 4 locks are held):
        let mut persisted = Vec::with_capacity(envelopes.len());
        for env in &envelopes {
            persisted.push(pg_insert_envelope_tx(&mut tx, env).await?);
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit store_wrapped_envelopes_batch tx", &e))?;
        Ok(persisted)
    }

    async fn revoke_resource_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        recipient_device_id: Option<&DeviceId>,
        key_version: Option<u32>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        let ver_i32 = key_version
            .map(|ver| {
                if ver == 0 {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_KEY_VERSION",
                        message: "key_version must be >= 1".to_owned(),
                    });
                }
                u32_to_pg_i32(ver, "key_version")
            })
            .transpose()?;

        let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin revoke_resource_envelopes tx", &e))?;

        // Level 2 / Level 3: Acquire `FOR UPDATE` immediately for workspace manifests (never
        // `FOR SHARE` -> `FOR UPDATE` lock upgrade!) so we can atomically mark stale if any
        // manifest envelope is revoked; non-manifest docs keep `FOR SHARE`.
        let lock_sql = if is_manifest {
            "SELECT 1 FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE"
        } else {
            "SELECT 1 FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2 FOR SHARE"
        };
        let exists = sqlx::query(lock_sql)
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check opaque_resource for revoke", &e))?
            .is_some();
        if !exists {
            return Err(ServerError::NotFound(
                "opaque resource not found".to_owned(),
            ));
        }

        let mut affected = sqlx::query(
            "WITH locked AS MATERIALIZED ( \
                 SELECT envelope_id FROM wrapped_key_envelopes \
                 WHERE workspace_id = $1 AND resource_id = $2 \
                   AND ($3::text IS NULL OR recipient_user_id = $3) \
                   AND ($4::text IS NULL OR recipient_device_id = $4) \
                   AND ($5::integer IS NULL OR key_version = $5) \
                   AND status = 'active' \
                 ORDER BY envelope_id ASC \
                 FOR UPDATE \
             ) \
             UPDATE wrapped_key_envelopes e \
             SET status = 'revoked', revoked_at = $6 \
             FROM locked \
             WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(recipient_user_id.map(UserId::as_str))
        .bind(recipient_device_id.map(DeviceId::as_str))
        .bind(ver_i32)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke_resource_envelopes", &e))?
        .rows_affected();

        if recipient_user_id.is_none() && recipient_device_id.is_none() {
            affected += sqlx::query(
                "UPDATE workspace_wrapped_deks SET status = 'revoked', revoked_at = $4 \
                 WHERE workspace_id = $1 AND resource_id = $2 \
                   AND ($3::integer IS NULL OR key_version = $3) \
                   AND status = 'active'",
            )
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .bind(ver_i32)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke resource workspace_wrapped_deks", &e))?
            .rows_affected();
        }

        if is_manifest && affected >= 1 {
            sqlx::query(
                "UPDATE opaque_resources \
                 SET wkek_epoch_status = 'stale', \
                     wkek_stale_reason = COALESCE(wkek_stale_reason, $3), \
                     wkek_stale_since = COALESCE(wkek_stale_since, $4), \
                     updated_at = CASE WHEN wkek_epoch_status = 'active' THEN $4 ELSE updated_at END \
                 WHERE workspace_id = $1 AND resource_id = $2",
            )
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .bind(WKEK_STALE_REASON_ENVELOPE_REVOKED)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("mark workspace manifest stale on envelope revoke", &e))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit revoke_resource_envelopes tx", &e))?;
        Ok(affected)
    }

    async fn revoke_user_envelopes_in_scope(
        &self,
        user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        let affected = sqlx::query(
            "WITH locked AS MATERIALIZED ( \
                 SELECT envelope_id FROM wrapped_key_envelopes \
                 WHERE recipient_user_id = $1 AND workspace_id = $2 \
                   AND ($3::text IS NULL OR resource_id = $3) \
                   AND status = 'active' \
                 ORDER BY envelope_id ASC \
                 FOR UPDATE \
             ) \
             UPDATE wrapped_key_envelopes e \
             SET status = 'revoked', revoked_at = $4 \
             FROM locked \
             WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
        )
        .bind(user_id.as_str())
        .bind(workspace_id.as_str())
        .bind(resource_id.map(ResourceId::as_str))
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("revoke_user_envelopes_in_scope", &e))?
        .rows_affected();

        Ok(affected)
    }

    async fn revoke_all_user_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<UserKeyRevocationResult, ServerError> {
        let mut locked_ws_ids = pg_discover_user_manifest_workspaces(&self.pool, user_id).await?;

        for _attempt in 0..MAX_STALE_WKEK_DISCOVERY_RETRIES {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_sqlx_err("begin revoke_all_user_keys tx", &e))?;

            // ADR-005 §3.4.1 Level 2: Lock candidate workspace manifests in `workspace_id ASC`.
            let lock_vec: Vec<String> = locked_ws_ids.iter().cloned().collect();
            pg_lock_workspace_manifests_for_update_tx(&mut tx, &lock_vec).await?;

            // ADR-005 §3.4.1 Level 3b: Lock owning account FOR SHARE before Level 4 device rows.
            sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1 FOR SHARE")
                .bind(user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("lock account FOR SHARE for revoke_all_user_keys", &e))?;

            // ADR-005 §3.4.1 Level 4: Lock all user device rows in deterministic `device_id ASC` order.
            sqlx::query(
                "SELECT device_id FROM device_public_keys \
                 WHERE user_id = $1 \
                 ORDER BY device_id ASC \
                 FOR UPDATE",
            )
            .bind(user_id.as_str())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock user devices in sorted order", &e))?;

            let revoked_devices = sqlx::query(
                "UPDATE device_public_keys SET status = 'revoked', revoked_at = $2 \
                 WHERE user_id = $1 AND status != 'revoked'",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user devices", &e))?
            .rows_affected();

            // ADR-005 §3.4.1 Level 5: Revoke sessions -> step_up_assertions -> wrapped_key_envelopes.
            sqlx::query(
                "UPDATE sessions SET revoked_at = $2 \
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user sessions", &e))?;

            sqlx::query(
                "UPDATE step_up_assertions SET revoked_at = $2 \
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user step_up_assertions", &e))?;

            let revoked_envelopes = sqlx::query(
                "WITH locked AS MATERIALIZED ( \
                     SELECT envelope_id FROM wrapped_key_envelopes \
                     WHERE recipient_user_id = $1 AND status = 'active' \
                     ORDER BY envelope_id ASC \
                     FOR UPDATE \
                 ) \
                 UPDATE wrapped_key_envelopes e \
                 SET status = 'revoked', revoked_at = $2 \
                 FROM locked \
                 WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user envelopes", &e))?
            .rows_affected();

            pg_delete_edit_leases_for_user_tx(&mut tx, user_id).await?;

            // TOCTOU fixed-point re-query (holding Level 3b account lock + Level 4 all user devices revoked).
            let discovered_now = pg_discover_user_manifest_workspaces(&mut *tx, user_id).await?;
            let missing: Vec<String> = discovered_now.difference(&locked_ws_ids).cloned().collect();
            if !missing.is_empty() {
                tx.rollback()
                    .await
                    .map_err(|e| map_sqlx_err("rollback revoke_all_user_keys retry tx", &e))?;
                locked_ws_ids.extend(missing);
                continue;
            }

            let affected_vec: Vec<String> = discovered_now.into_iter().collect();
            pg_mark_workspace_manifests_stale_tx(
                &mut tx,
                &affected_vec,
                WKEK_STALE_REASON_ACCOUNT_REVOKED,
                now,
            )
            .await?;

            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit revoke_all_user_keys tx", &e))?;

            let affected_stale_workspace_ids = affected_vec
                .into_iter()
                .map(|ws| WorkspaceId::new(ws).map_err(ServerError::from))
                .collect::<Result<Vec<_>, _>>()?;

            return Ok(UserKeyRevocationResult {
                revoked_devices,
                revoked_envelopes,
                affected_stale_workspace_ids,
            });
        }

        Err(ServerError::Conflict {
            code: "CONCURRENT_WORKSPACE_CHURN",
            message: "account key revocation exceeded retry limit due to concurrent workspace manifest updates; retry"
                .to_owned(),
        })
    }

    async fn revoke_account_and_all_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<AccountRevocationResult, ServerError> {
        let mut locked_ws_ids = pg_discover_user_manifest_workspaces(&self.pool, user_id).await?;

        for _attempt in 0..MAX_STALE_WKEK_DISCOVERY_RETRIES {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_sqlx_err("begin revoke_account_and_all_keys tx", &e))?;

            // ADR-005 §3.4.1 Level 2: Lock candidate workspace manifests in `workspace_id ASC`.
            let lock_vec: Vec<String> = locked_ws_ids.iter().cloned().collect();
            pg_lock_workspace_manifests_for_update_tx(&mut tx, &lock_vec).await?;

            // ADR-005 §3.4.1 Level 3b (M-2): Lock owning account FOR NO KEY UPDATE and transition
            // non-key columns (`status`, `updated_at`, `status_changed_at`) atomically in the same
            // transaction as sessions, step-up assertions, device keys, envelopes, and stale-WKEK
            // marking (avoids conflicting with PostgreSQL implicit FK `FOR KEY SHARE`).
            let existing =
                sqlx::query("SELECT status FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE")
                    .bind(user_id.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| {
                        map_sqlx_err(
                            "lock account FOR NO KEY UPDATE for revoke_account_and_all_keys",
                            &e,
                        )
                    })?;
            if existing.is_none() {
                return Err(ServerError::NotFound("account not found".to_owned()));
            }
            sqlx::query(
                "UPDATE accounts SET status = 'revoked', updated_at = $2, status_changed_at = $2 \
                 WHERE user_id = $1",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("update account status to revoked", &e))?;

            // ADR-005 §3.4.1 Level 4: Lock all user device rows in deterministic `device_id ASC` order.
            sqlx::query(
                "SELECT device_id FROM device_public_keys \
                 WHERE user_id = $1 \
                 ORDER BY device_id ASC \
                 FOR UPDATE",
            )
            .bind(user_id.as_str())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock user devices in sorted order", &e))?;

            let revoked_devices = sqlx::query(
                "UPDATE device_public_keys SET status = 'revoked', revoked_at = $2 \
                 WHERE user_id = $1 AND status != 'revoked'",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user devices", &e))?
            .rows_affected();

            // ADR-005 §3.4.1 Level 5: Revoke sessions -> step_up_assertions -> wrapped_key_envelopes.
            let revoked_sessions = sqlx::query(
                "UPDATE sessions SET revoked_at = $2 \
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user sessions", &e))?
            .rows_affected();

            sqlx::query(
                "UPDATE step_up_assertions SET revoked_at = $2 \
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user step_up_assertions", &e))?;

            let revoked_envelopes = sqlx::query(
                "WITH locked AS MATERIALIZED ( \
                     SELECT envelope_id FROM wrapped_key_envelopes \
                     WHERE recipient_user_id = $1 AND status = 'active' \
                     ORDER BY envelope_id ASC \
                     FOR UPDATE \
                 ) \
                 UPDATE wrapped_key_envelopes e \
                 SET status = 'revoked', revoked_at = $2 \
                 FROM locked \
                 WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
            )
            .bind(user_id.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user envelopes", &e))?
            .rows_affected();

            pg_delete_edit_leases_for_user_tx(&mut tx, user_id).await?;

            // TOCTOU fixed-point re-query (holding Level 3b account FOR NO KEY UPDATE + Level 4 all devices revoked).
            let discovered_now = pg_discover_user_manifest_workspaces(&mut *tx, user_id).await?;
            let missing: Vec<String> = discovered_now.difference(&locked_ws_ids).cloned().collect();
            if !missing.is_empty() {
                tx.rollback().await.map_err(|e| {
                    map_sqlx_err("rollback revoke_account_and_all_keys retry tx", &e)
                })?;
                locked_ws_ids.extend(missing);
                continue;
            }

            let affected_vec: Vec<String> = discovered_now.into_iter().collect();
            pg_mark_workspace_manifests_stale_tx(
                &mut tx,
                &affected_vec,
                WKEK_STALE_REASON_ACCOUNT_REVOKED,
                now,
            )
            .await?;

            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit revoke_account_and_all_keys tx", &e))?;

            let affected_stale_workspace_ids = affected_vec
                .into_iter()
                .map(|ws| WorkspaceId::new(ws).map_err(ServerError::from))
                .collect::<Result<Vec<_>, _>>()?;

            return Ok(AccountRevocationResult {
                revoked_sessions,
                revoked_devices,
                revoked_envelopes,
                affected_stale_workspace_ids,
            });
        }

        Err(ServerError::Conflict {
            code: "CONCURRENT_WORKSPACE_CHURN",
            message: "account revocation exceeded retry limit due to concurrent workspace manifest updates; retry"
                .to_owned(),
        })
    }

    async fn find_workspace_current_wk_version(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<u32>, ServerError> {
        let row = sqlx::query(
            "SELECT current_key_version FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id IN ($2, $3) \
             ORDER BY CASE WHEN resource_id = $2 THEN 0 ELSE 1 END \
             LIMIT 1",
        )
        .bind(workspace_id.as_str())
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_workspace_current_wk_version", &e))?;

        match row {
            Some(r) => {
                let raw: i32 = r
                    .try_get("current_key_version")
                    .map_err(|e| map_sqlx_err("read workspace manifest current_key_version", &e))?;
                Ok(Some(pg_i32_to_u32(raw, "current_key_version")?))
            }
            None => Ok(None),
        }
    }

    async fn find_workspace_wkek_epoch_state(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<WorkspaceWkekEpochState>, ServerError> {
        let row = sqlx::query(
            "SELECT current_key_version, wkek_epoch_status, wkek_stale_reason, wkek_stale_since \
             FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id IN ($2, $3) \
             ORDER BY CASE WHEN resource_id = $2 THEN 0 ELSE 1 END \
             LIMIT 1",
        )
        .bind(workspace_id.as_str())
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_workspace_wkek_epoch_state", &e))?;

        match row {
            Some(r) => {
                let raw_ver: i32 = r
                    .try_get("current_key_version")
                    .map_err(|e| map_sqlx_err("read workspace manifest current_key_version", &e))?;
                let raw_status: String = r
                    .try_get("wkek_epoch_status")
                    .map_err(|e| map_sqlx_err("read workspace manifest wkek_epoch_status", &e))?;
                let stale_reason: Option<String> = r
                    .try_get("wkek_stale_reason")
                    .map_err(|e| map_sqlx_err("read workspace manifest wkek_stale_reason", &e))?;
                let stale_since: Option<DateTime<Utc>> = r
                    .try_get("wkek_stale_since")
                    .map_err(|e| map_sqlx_err("read workspace manifest wkek_stale_since", &e))?;
                Ok(Some(WorkspaceWkekEpochState {
                    wk_version: pg_i32_to_u32(raw_ver, "current_key_version")?,
                    status: WkekEpochStatus::from_db_str(&raw_status)?,
                    stale_reason,
                    stale_since,
                }))
            }
            None => Ok(None),
        }
    }

    async fn create_resource_with_workspace_wrapped_dek(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        self.create_resource_with_workspace_wrapped_dek_and_commitment(
            resource,
            wrapped_dek,
            require_pq_hybrid_wkek,
            enforce_stale_wkek,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        self.rotate_resource_workspace_wrapped_dek_and_commitment(
            workspace_id,
            resource_id,
            new_blob_id,
            new_key_version,
            expected_current_key_version,
            require_existing_team_pool,
            require_pq_hybrid_wkek,
            enforce_stale_wkek,
            new_wrapped_dek,
            None,
            false,
            now,
        )
        .await
    }

    async fn find_active_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: Option<u32>,
    ) -> Result<Option<WorkspaceWrappedDekRecord>, ServerError> {
        let ver_i32 = key_version
            .map(|ver| u32_to_pg_i32(ver, "key_version"))
            .transpose()?;
        let row = sqlx::query(
            "SELECT wrapped_dek_id, workspace_id, resource_id, key_version, wk_version, \
                    wrap_algorithm, payload_cipher_suite, nonce, wrapped_dek_ciphertext, \
                    integrity_tag, aad_context, status, created_at, revoked_at \
             FROM workspace_wrapped_deks \
             WHERE workspace_id = $1 AND resource_id = $2 AND status = 'active' \
               AND ($3::integer IS NULL OR key_version = $3) \
             ORDER BY key_version DESC, wrapped_dek_id ASC \
             LIMIT 1",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(ver_i32)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_active_workspace_wrapped_dek", &e))?;

        row.as_ref()
            .map(parse_workspace_wrapped_dek_row)
            .transpose()
    }

    async fn list_workspace_wrapped_deks(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        active_only: bool,
    ) -> Result<Vec<WorkspaceWrappedDekRecord>, ServerError> {
        let rows = sqlx::query(
            "SELECT wrapped_dek_id, workspace_id, resource_id, key_version, wk_version, \
                    wrap_algorithm, payload_cipher_suite, nonce, wrapped_dek_ciphertext, \
                    integrity_tag, aad_context, status, created_at, revoked_at \
             FROM workspace_wrapped_deks \
             WHERE workspace_id = $1 AND resource_id = $2 \
               AND (NOT $3 OR status = 'active') \
             ORDER BY key_version DESC, wrapped_dek_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(active_only)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_workspace_wrapped_deks", &e))?;

        rows.iter().map(parse_workspace_wrapped_dek_row).collect()
    }

    async fn find_account_root_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<AccountRootIdentityRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                    pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at \
             FROM account_root_identities \
             WHERE user_id = $1",
        )
        .bind(user_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_account_root_identity", &e))?;

        row.as_ref()
            .map(parse_account_root_identity_row)
            .transpose()
    }

    async fn register_account_root_identity(
        &self,
        req: RegisterAccountRootRequest,
    ) -> Result<RegisterAccountRootResult, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin register_account_root_identity tx", &e))?;

        // ADR-005 §3.4.1 Level 3b: Lock owning account FOR NO KEY UPDATE (mutually excludes
        // register_device_key/roster/reset without conflicting with implicit FK FOR KEY SHARE).
        let acct_row =
            sqlx::query("SELECT status FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE")
                .bind(req.user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err(
                        "lock account FOR NO KEY UPDATE for register_account_root",
                        &e,
                    )
                })?
                .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
        let raw_status: String = acct_row
            .try_get("status")
            .map_err(|e| map_sqlx_err("read account status", &e))?;
        let status = AccountStatus::from_db_str(&raw_status)?;
        if status != AccountStatus::Active {
            return Err(ServerError::AccountInactive { status });
        }

        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM account_root_identities WHERE user_id = $1)",
        )
        .bind(req.user_id.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("check existing account_root_identities", &e))?;
        if exists {
            return Err(ServerError::Conflict {
                code: "ROOT_IDENTITY_ALREADY_EXISTS",
                message: "account already has a registered root signing identity".to_owned(),
            });
        }

        let computed_hash = verify_device_roster_transition(None, &req.genesis_statement)
            .map_err(map_roster_crypto_err)?;
        if !ct_eq_32(&computed_hash, &req.statement_hash) {
            return Err(ServerError::Internal(
                "genesis device roster hash mismatch".to_owned(),
            ));
        }

        // ADR-005 §3.4.1 Level 4: Lock all user device rows in deterministic `device_id ASC` order.
        let dev_rows = sqlx::query(
            "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                    algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
             FROM device_public_keys \
             WHERE user_id = $1 \
             ORDER BY device_id ASC \
             FOR UPDATE",
        )
        .bind(req.user_id.as_str())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock user devices for register_account_root", &e))?;
        let db_devices: Vec<DevicePublicKeyRecord> = dev_rows
            .iter()
            .map(parse_device_key_row)
            .collect::<Result<_, _>>()?;

        reconcile_genesis_roster_with_devices(&req.user_id, &req.genesis_statement, &db_devices)?;

        let issued_at =
            DateTime::from_timestamp(req.genesis_statement.issued_at, 0).ok_or_else(|| {
                ServerError::BadRequest {
                    code: "DEVICE_ROSTER_INVALID",
                    message: "issued_at timestamp out of range".to_owned(),
                }
            })?;
        let sig_bytes = *req.genesis_statement.signature.as_bytes();

        let root_row = sqlx::query(
            "INSERT INTO account_root_identities \
             (user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
              pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at) \
             VALUES ($1, 1, $2, $3, $4, 1, $5, $6, $6) \
             RETURNING user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                       pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at",
        )
        .bind(req.user_id.as_str())
        .bind(req.root_signing_pk_ed25519.as_slice())
        .bind(req.signature_algorithm.as_str())
        .bind(req.pq_signing_pk.as_deref())
        .bind(req.statement_hash.as_slice())
        .bind(req.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ServerError::Conflict {
                    code: "ROOT_IDENTITY_ALREADY_EXISTS",
                    message: "account already has a registered root signing identity".to_owned(),
                }
            } else {
                map_sqlx_err("insert account_root_identities", &err)
            }
        })?;
        let root_identity = parse_account_root_identity_row(&root_row)?;

        let stmt_row = sqlx::query(
            "INSERT INTO device_roster_statements \
             (user_id, root_generation, roster_seq, prev_hash, statement_hash, \
              canonical_payload, signature_algorithm, signature, pq_signature, issued_at, recorded_at) \
             VALUES ($1, 1, 1, $2, $3, $4, $5, $6, $7, $8, $9) \
             RETURNING user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                       canonical_payload, signature_algorithm, signature, pq_signature, issued_at, recorded_at",
        )
        .bind(req.user_id.as_str())
        .bind(req.genesis_statement.prev_hash.as_slice())
        .bind(req.statement_hash.as_slice())
        .bind(&req.canonical_payload)
        .bind(req.genesis_statement.signature_algorithm.as_str())
        .bind(sig_bytes.as_slice())
        .bind(req.genesis_statement.pq_signature.as_deref())
        .bind(issued_at)
        .bind(req.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("insert genesis device_roster_statements", &e))?;
        let genesis_statement = parse_device_roster_statement_row(&stmt_row)?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit register_account_root_identity tx", &e))?;

        Ok(RegisterAccountRootResult {
            root_identity,
            genesis_statement,
        })
    }

    async fn append_device_roster_statement(
        &self,
        req: AppendDeviceRosterRequest,
    ) -> Result<AppendDeviceRosterResult, ServerError> {
        let candidate_revoked_ids: Vec<String> = req
            .statement
            .entries
            .iter()
            .filter(|e| e.status == RosterDeviceStatus::Revoked)
            .map(|e| e.device_id.clone())
            .collect();
        let mut locked_ws_ids =
            pg_discover_devices_manifest_workspaces(&self.pool, &candidate_revoked_ids).await?;

        for _attempt in 0..MAX_STALE_WKEK_DISCOVERY_RETRIES {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_sqlx_err("begin append_device_roster_statement tx", &e))?;

            // ADR-005 §3.4.1 Level 2: Lock candidate workspace manifests in `workspace_id ASC`.
            let lock_vec: Vec<String> = locked_ws_ids.iter().cloned().collect();
            pg_lock_workspace_manifests_for_update_tx(&mut tx, &lock_vec).await?;

            // ADR-005 §3.4.1 Level 3b: Lock owning account FOR NO KEY UPDATE + account_root_identities FOR UPDATE.
            let acct_row =
                sqlx::query("SELECT status FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE")
                    .bind(req.user_id.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| {
                        map_sqlx_err("lock account FOR NO KEY UPDATE for roster append", &e)
                    })?
                    .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
            let raw_acct_status: String = acct_row
                .try_get("status")
                .map_err(|e| map_sqlx_err("read account status", &e))?;
            let acct_status = AccountStatus::from_db_str(&raw_acct_status)?;
            if acct_status != AccountStatus::Active {
                return Err(ServerError::AccountInactive {
                    status: acct_status,
                });
            }

            let root_row = sqlx::query(
                "SELECT user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                        pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at \
                 FROM account_root_identities \
                 WHERE user_id = $1 \
                 FOR UPDATE",
            )
            .bind(req.user_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock account_root_identities FOR UPDATE", &e))?
            .ok_or_else(|| ServerError::NotFoundCoded {
                code: "ROOT_IDENTITY_NOT_FOUND",
                message: "account has no registered root signing identity".to_owned(),
            })?;
            let root = parse_account_root_identity_row(&root_row)?;

            if req.statement.root_generation != root.root_generation {
                return Err(ServerError::Conflict {
                    code: "ROSTER_SEQUENCE_CONFLICT",
                    message: format!(
                        "expected root_generation {}, got {}",
                        root.root_generation, req.statement.root_generation
                    ),
                });
            }
            if !ct_eq_slice(&req.statement.root_pk, &root.root_signing_pk_ed25519) {
                return Err(ServerError::BadRequest {
                    code: "DEVICE_ROSTER_INVALID",
                    message: "statement root_pk does not match account root identity".to_owned(),
                });
            }

            let prev_stmt = if root.current_roster_seq >= 1 {
                let gen_i64 = u64_to_pg_i64(root.root_generation, "root_generation")?;
                let seq_i64 = u64_to_pg_i64(root.current_roster_seq, "current_roster_seq")?;
                let prev_row = sqlx::query(
                    "SELECT user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                            canonical_payload, signature_algorithm, signature, pq_signature, \
                            issued_at, recorded_at \
                     FROM device_roster_statements \
                     WHERE user_id = $1 AND root_generation = $2 AND roster_seq = $3",
                )
                .bind(req.user_id.as_str())
                .bind(gen_i64)
                .bind(seq_i64)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("fetch previous device_roster_statement", &e))?
                .ok_or_else(|| {
                    ServerError::Internal("missing previous device roster statement".to_owned())
                })?;
                Some(parse_device_roster_statement_row(&prev_row)?.to_statement()?)
            } else {
                None
            };

            let computed_hash = verify_device_roster_transition(prev_stmt.as_ref(), &req.statement)
                .map_err(map_roster_crypto_err)?;
            if !ct_eq_32(&computed_hash, &req.statement_hash) {
                return Err(ServerError::Internal(
                    "device roster statement hash mismatch".to_owned(),
                ));
            }

            // ADR-005 §3.4.1 Level 4: Lock ALL user devices in deterministic `device_id ASC` order.
            let dev_rows = sqlx::query(
                "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                        algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
                 FROM device_public_keys \
                 WHERE user_id = $1 \
                 ORDER BY device_id ASC \
                 FOR UPDATE",
            )
            .bind(req.user_id.as_str())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock user devices for roster append", &e))?;
            let db_devices: Vec<DevicePublicKeyRecord> = dev_rows
                .iter()
                .map(parse_device_key_row)
                .collect::<Result<_, _>>()?;

            let reconciliation = reconcile_roster_transition_with_devices(
                &req.user_id,
                &req.caller_device_id,
                &req.statement,
                &db_devices,
                req.pending_recovery.as_ref(),
            )?;

            // Activate newly approved devices (`pending_approval -> active`).
            if !reconciliation.newly_activated_device_ids.is_empty() {
                let act_ids: Vec<String> = reconciliation
                    .newly_activated_device_ids
                    .iter()
                    .map(|d| d.as_str().to_owned())
                    .collect();
                sqlx::query(
                    "UPDATE device_public_keys SET status = 'active' \
                     WHERE user_id = $1 AND device_id = ANY($2) AND status = 'pending_approval'",
                )
                .bind(req.user_id.as_str())
                .bind(&act_ids)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("activate approved devices", &e))?;
            }

            // Revoke newly revoked devices (`active | pending_approval -> revoked`).
            let rev_ids: Vec<String> = reconciliation
                .newly_revoked_device_ids
                .iter()
                .map(|d| d.as_str().to_owned())
                .collect();
            let mut revoked_sessions = 0u64;
            let mut revoked_envelopes = 0u64;
            if !rev_ids.is_empty() {
                sqlx::query(
                    "UPDATE device_public_keys SET status = 'revoked', revoked_at = $3 \
                     WHERE user_id = $1 AND device_id = ANY($2) AND status != 'revoked'",
                )
                .bind(req.user_id.as_str())
                .bind(&rev_ids)
                .bind(req.now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("revoke roster devices", &e))?;

                // ADR-005 §3.4.1 Level 5: sessions -> step_up_assertions -> wrapped_key_envelopes.
                let revoked_session_rows = sqlx::query(
                    "UPDATE sessions SET revoked_at = $3 \
                     WHERE user_id = $1 AND device_id = ANY($2) AND revoked_at IS NULL \
                     RETURNING session_id",
                )
                .bind(req.user_id.as_str())
                .bind(&rev_ids)
                .bind(req.now)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("revoke sessions for roster-revoked devices", &e))?;
                revoked_sessions = u64::try_from(revoked_session_rows.len()).unwrap_or(u64::MAX);

                if !revoked_session_rows.is_empty() {
                    let sids: Vec<Uuid> = revoked_session_rows
                        .iter()
                        .map(|r| {
                            r.try_get::<Uuid, _>("session_id")
                                .map_err(|e| map_sqlx_err("read revoked session_id", &e))
                        })
                        .collect::<Result<_, _>>()?;
                    sqlx::query(
                        "UPDATE step_up_assertions SET revoked_at = $2 \
                         WHERE session_id = ANY($1) AND revoked_at IS NULL",
                    )
                    .bind(&sids)
                    .bind(req.now)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        map_sqlx_err("revoke step_up_assertions for revoked sessions", &e)
                    })?;
                }

                revoked_envelopes = sqlx::query(
                    "WITH locked AS MATERIALIZED ( \
                         SELECT envelope_id FROM wrapped_key_envelopes \
                         WHERE recipient_device_id = ANY($1) AND status = 'active' \
                         ORDER BY envelope_id ASC \
                         FOR UPDATE \
                     ) \
                     UPDATE wrapped_key_envelopes e \
                     SET status = 'revoked', revoked_at = $2 \
                     FROM locked \
                     WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
                )
                .bind(&rev_ids)
                .bind(req.now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("revoke envelopes for roster-revoked devices", &e))?
                .rows_affected();
            }

            // ADR-005 §3.3.3: Bind `sessions.device_id` strictly at Level 5 on recovery commit!
            let mut session_bound_device_id = None;
            if reconciliation.is_recovery_activation
                && let Some(ctx) = req.pending_recovery.as_ref()
            {
                let bound_rows = sqlx::query(
                    "UPDATE sessions SET device_id = $3 \
                     WHERE session_id = $1 AND user_id = $2 \
                       AND device_id IS NULL AND revoked_at IS NULL",
                )
                .bind(ctx.session_id)
                .bind(req.user_id.as_str())
                .bind(ctx.caller_device_id.as_str())
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("bind recovery session device on roster commit", &e))?
                .rows_affected();
                if bound_rows == 0 {
                    let sess_row = sqlx::query(
                        "SELECT user_id, revoked_at FROM sessions WHERE session_id = $1",
                    )
                    .bind(ctx.session_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| map_sqlx_err("inspect recovery session after 0-row bind", &e))?;
                    let Some(row) = sess_row else {
                        return Err(ServerError::SessionInvalid);
                    };
                    let sess_uid: String = row
                        .try_get("user_id")
                        .map_err(|e| map_sqlx_err("read recovery session user_id", &e))?;
                    let sess_revoked_at: Option<DateTime<Utc>> = row
                        .try_get("revoked_at")
                        .map_err(|e| map_sqlx_err("read recovery session revoked_at", &e))?;
                    if sess_uid != req.user_id.as_str() || sess_revoked_at.is_some() {
                        return Err(ServerError::SessionRevoked);
                    }
                    return Err(ServerError::DpopSessionDeviceMismatch);
                }
                session_bound_device_id = Some(ctx.caller_device_id.clone());
            }

            // Strictly AFTER recovery session binding so `document_edit_leases` is always LAST in L5.
            if !rev_ids.is_empty() {
                pg_delete_edit_leases_for_devices_tx(&mut tx, &rev_ids).await?;
            }

            // TOCTOU fixed-point re-query for any newly revoked devices.
            let affected_vec = if rev_ids.is_empty() {
                Vec::new()
            } else {
                let discovered_now =
                    pg_discover_devices_manifest_workspaces(&mut *tx, &rev_ids).await?;
                let missing: Vec<String> =
                    discovered_now.difference(&locked_ws_ids).cloned().collect();
                if !missing.is_empty() {
                    tx.rollback().await.map_err(|e| {
                        map_sqlx_err("rollback append_device_roster_statement retry tx", &e)
                    })?;
                    locked_ws_ids.extend(missing);
                    continue;
                }
                let affected: Vec<String> = discovered_now.into_iter().collect();
                pg_mark_workspace_manifests_stale_tx(
                    &mut tx,
                    &affected,
                    WKEK_STALE_REASON_DEVICE_REVOKED,
                    req.now,
                )
                .await?;
                affected
            };

            let issued_at =
                DateTime::from_timestamp(req.statement.issued_at, 0).ok_or_else(|| {
                    ServerError::BadRequest {
                        code: "DEVICE_ROSTER_INVALID",
                        message: "issued_at timestamp out of range".to_owned(),
                    }
                })?;
            let gen_i64 = u64_to_pg_i64(req.statement.root_generation, "root_generation")?;
            let seq_i64 = u64_to_pg_i64(req.statement.roster_seq, "roster_seq")?;
            let sig_bytes = *req.statement.signature.as_bytes();

            let stmt_row = sqlx::query(
                "INSERT INTO device_roster_statements \
                 (user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                  canonical_payload, signature_algorithm, signature, pq_signature, issued_at, recorded_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 RETURNING user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                           canonical_payload, signature_algorithm, signature, pq_signature, issued_at, recorded_at",
            )
            .bind(req.user_id.as_str())
            .bind(gen_i64)
            .bind(seq_i64)
            .bind(req.statement.prev_hash.as_slice())
            .bind(req.statement_hash.as_slice())
            .bind(&req.canonical_payload)
            .bind(req.statement.signature_algorithm.as_str())
            .bind(sig_bytes.as_slice())
            .bind(req.statement.pq_signature.as_deref())
            .bind(issued_at)
            .bind(req.now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| {
                if is_unique_violation(&err) {
                    ServerError::Conflict {
                        code: "ROSTER_SEQUENCE_CONFLICT",
                        message: "device roster sequence or statement hash already exists"
                            .to_owned(),
                    }
                } else {
                    map_sqlx_err("insert device_roster_statements", &err)
                }
            })?;
            let statement_rec = parse_device_roster_statement_row(&stmt_row)?;

            let updated_root_row = sqlx::query(
                "UPDATE account_root_identities \
                 SET current_roster_seq = $2, current_roster_hash = $3, updated_at = $4 \
                 WHERE user_id = $1 \
                 RETURNING user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                           pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at",
            )
            .bind(req.user_id.as_str())
            .bind(seq_i64)
            .bind(req.statement_hash.as_slice())
            .bind(req.now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("update account_root_identities head", &e))?;
            let updated_root = parse_account_root_identity_row(&updated_root_row)?;

            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit append_device_roster_statement tx", &e))?;

            let affected_stale_workspace_ids = affected_vec
                .into_iter()
                .map(|ws| WorkspaceId::new(ws).map_err(ServerError::from))
                .collect::<Result<Vec<_>, _>>()?;

            return Ok(AppendDeviceRosterResult {
                root_identity: updated_root,
                statement: statement_rec,
                activated_device_ids: reconciliation.newly_activated_device_ids,
                revoked_device_ids: reconciliation.newly_revoked_device_ids,
                revoked_sessions,
                revoked_envelopes,
                affected_stale_workspace_ids,
                session_bound_device_id,
            });
        }

        Err(ServerError::Conflict {
            code: "CONCURRENT_WORKSPACE_CHURN",
            message: "device roster update exceeded retry limit due to concurrent workspace manifest updates; retry".to_owned(),
        })
    }

    async fn reset_account_root_identity(
        &self,
        req: ResetAccountRootRequest,
    ) -> Result<ResetAccountRootResult, ServerError> {
        let mut locked_ws_ids =
            pg_discover_user_manifest_workspaces(&self.pool, &req.user_id).await?;

        for _attempt in 0..MAX_STALE_WKEK_DISCOVERY_RETRIES {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_sqlx_err("begin reset_account_root_identity tx", &e))?;

            // ADR-005 §3.4.1 Level 2: Lock candidate workspace manifests in `workspace_id ASC`.
            let lock_vec: Vec<String> = locked_ws_ids.iter().cloned().collect();
            pg_lock_workspace_manifests_for_update_tx(&mut tx, &lock_vec).await?;

            // ADR-005 §3.4.1 Level 3b: Lock accounts FOR NO KEY UPDATE -> account_root_identities FOR UPDATE.
            let existing_acct =
                sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE")
                    .bind(req.user_id.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| {
                        map_sqlx_err("lock account FOR NO KEY UPDATE for reset_account_root", &e)
                    })?;
            if existing_acct.is_none() {
                return Err(ServerError::NotFound("account not found".to_owned()));
            }

            let existing_root_row = sqlx::query(
                "SELECT user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                        pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at \
                 FROM account_root_identities \
                 WHERE user_id = $1 \
                 FOR UPDATE",
            )
            .bind(req.user_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock account_root_identities for reset", &e))?
            .ok_or_else(|| ServerError::NotFoundCoded {
                code: "ROOT_IDENTITY_NOT_FOUND",
                message: "target account does not have a registered root signing identity"
                    .to_owned(),
            })?;
            let existing_root = parse_account_root_identity_row(&existing_root_row)?;
            let next_generation =
                existing_root
                    .root_generation
                    .checked_add(1)
                    .ok_or_else(|| ServerError::Conflict {
                        code: "ROSTER_SEQUENCE_CONFLICT",
                        message: "root_generation overflow".to_owned(),
                    })?;
            let next_gen_i64 = u64_to_pg_i64(next_generation, "root_generation")?;

            // ADR-005 §3.4.1 Level 4: Lock ALL user devices in `device_id ASC` order & revoke active + pending.
            sqlx::query(
                "SELECT device_id FROM device_public_keys \
                 WHERE user_id = $1 \
                 ORDER BY device_id ASC \
                 FOR UPDATE",
            )
            .bind(req.user_id.as_str())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock user devices in sorted order for root reset", &e))?;

            let revoked_devices = sqlx::query(
                "UPDATE device_public_keys SET status = 'revoked', revoked_at = $2 \
                 WHERE user_id = $1 AND status != 'revoked'",
            )
            .bind(req.user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user devices for root reset", &e))?
            .rows_affected();

            // ADR-005 §3.4.1 Level 5: sessions -> step_up_assertions -> wrapped_key_envelopes.
            let revoked_sessions = sqlx::query(
                "UPDATE sessions SET revoked_at = $2 \
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(req.user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user sessions for root reset", &e))?
            .rows_affected();

            sqlx::query(
                "UPDATE step_up_assertions SET revoked_at = $2 \
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(req.user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user step_up_assertions for root reset", &e))?;

            let revoked_envelopes = sqlx::query(
                "WITH locked AS MATERIALIZED ( \
                     SELECT envelope_id FROM wrapped_key_envelopes \
                     WHERE recipient_user_id = $1 AND status = 'active' \
                     ORDER BY envelope_id ASC \
                     FOR UPDATE \
                 ) \
                 UPDATE wrapped_key_envelopes e \
                 SET status = 'revoked', revoked_at = $2 \
                 FROM locked \
                 WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
            )
            .bind(req.user_id.as_str())
            .bind(req.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("revoke all user envelopes for root reset", &e))?
            .rows_affected();

            pg_delete_edit_leases_for_user_tx(&mut tx, &req.user_id).await?;

            // TOCTOU fixed-point re-query while holding L3b account FOR NO KEY UPDATE + L4 all devices revoked.
            let discovered_now =
                pg_discover_user_manifest_workspaces(&mut *tx, &req.user_id).await?;
            let missing: Vec<String> = discovered_now.difference(&locked_ws_ids).cloned().collect();
            if !missing.is_empty() {
                tx.rollback().await.map_err(|e| {
                    map_sqlx_err("rollback reset_account_root_identity retry tx", &e)
                })?;
                locked_ws_ids.extend(missing);
                continue;
            }

            let affected_vec: Vec<String> = discovered_now.into_iter().collect();
            pg_mark_workspace_manifests_stale_tx(
                &mut tx,
                &affected_vec,
                WKEK_STALE_REASON_ACCOUNT_REVOKED,
                req.now,
            )
            .await?;

            // Increment root_generation, reset current_roster_seq = 0, preserve historical chains read-only!
            let updated_root_row = sqlx::query(
                "UPDATE account_root_identities \
                 SET root_generation = $2, \
                     root_signing_pk_ed25519 = $3, \
                     signature_algorithm = $4, \
                     pq_signing_pk = $5, \
                     current_roster_seq = 0, \
                     current_roster_hash = NULL, \
                     updated_at = $6 \
                 WHERE user_id = $1 \
                 RETURNING user_id, root_generation, root_signing_pk_ed25519, signature_algorithm, \
                           pq_signing_pk, current_roster_seq, current_roster_hash, created_at, updated_at",
            )
            .bind(req.user_id.as_str())
            .bind(next_gen_i64)
            .bind(req.new_root_signing_pk_ed25519.as_slice())
            .bind(req.signature_algorithm.as_str())
            .bind(req.new_pq_signing_pk.as_deref())
            .bind(req.now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("update account_root_identities on reset", &e))?;
            let updated_root = parse_account_root_identity_row(&updated_root_row)?;

            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit reset_account_root_identity tx", &e))?;

            let affected_stale_workspace_ids = affected_vec
                .into_iter()
                .map(|ws| WorkspaceId::new(ws).map_err(ServerError::from))
                .collect::<Result<Vec<_>, _>>()?;

            return Ok(ResetAccountRootResult {
                root_identity: updated_root,
                revoked_devices,
                revoked_sessions,
                revoked_envelopes,
                affected_stale_workspace_ids,
            });
        }

        Err(ServerError::Conflict {
            code: "CONCURRENT_WORKSPACE_CHURN",
            message: "root identity reset exceeded retry limit due to concurrent workspace manifest updates; retry".to_owned(),
        })
    }

    async fn list_device_roster_statements(
        &self,
        user_id: &UserId,
        root_generation: Option<u64>,
        since_roster_seq: Option<u64>,
    ) -> Result<Vec<DeviceRosterStatementRecord>, ServerError> {
        let gen_opt = root_generation
            .map(|g| u64_to_pg_i64(g, "root_generation"))
            .transpose()?;
        let since_i64 = u64_to_pg_i64(since_roster_seq.unwrap_or(0), "since_roster_seq")?;
        let rows = sqlx::query(
            "SELECT user_id, root_generation, roster_seq, prev_hash, statement_hash, \
                    canonical_payload, signature_algorithm, signature, pq_signature, \
                    issued_at, recorded_at \
             FROM device_roster_statements \
             WHERE user_id = $1 \
               AND ($2::bigint IS NULL OR root_generation = $2) \
               AND roster_seq > $3 \
             ORDER BY root_generation ASC, roster_seq ASC",
        )
        .bind(user_id.as_str())
        .bind(gen_opt)
        .bind(since_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_device_roster_statements", &e))?;

        rows.iter().map(parse_device_roster_statement_row).collect()
    }

    async fn find_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        wk_version: Option<u32>,
    ) -> Result<Option<WkekEpochCommitmentRecord>, ServerError> {
        let target_ver = match wk_version {
            Some(v) => v,
            None => match self.find_workspace_current_wk_version(workspace_id).await? {
                Some(v) => v,
                None => return Ok(None),
            },
        };
        let ver_i32 = u32_to_pg_i32(target_ver, "wk_version")?;
        let row = sqlx::query(
            "SELECT workspace_id, wk_version, prev_commitment_hash, commitment_hash, \
                    authority_seq, authority_statement_hash, wkek_key_commitment, \
                    recipient_devices_hash, wrap_posture, payload_cipher_suite, \
                    signer_user_id, signer_root_generation, signer_roster_seq, signer_device_id, \
                    canonical_payload, signature_algorithm, signature, pq_signature, \
                    issued_at, recorded_at \
             FROM workspace_wkek_epoch_commitments \
             WHERE workspace_id = $1 AND wk_version = $2",
        )
        .bind(workspace_id.as_str())
        .bind(ver_i32)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("find_wkek_epoch_commitment", &e))?;

        row.as_ref()
            .map(parse_wkek_epoch_commitment_row)
            .transpose()
    }

    async fn store_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        submission: WkekCommitmentSubmission,
    ) -> Result<WkekEpochCommitmentRecord, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin store_wkek_epoch_commitment tx", &e))?;

        // ADR-005 §3.4.1 Level 1: Workspace advisory lock.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire workspace advisory lock for wkek commitment", &e))?;

        // Level 2: Lock workspace manifest FOR UPDATE.
        let manifest_row = sqlx::query(
            "SELECT resource_id, current_key_version, wkek_epoch_status, wkek_stale_reason \
             FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id IN ($2, $3) \
             ORDER BY CASE WHEN resource_id = $2 THEN 0 ELSE 1 END \
             LIMIT 1 \
             FOR UPDATE",
        )
        .bind(workspace_id.as_str())
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock workspace manifest for wkek commitment", &e))?
        .ok_or_else(|| ServerError::NotFound("workspace manifest not found".to_owned()))?;
        let manifest_res_id: String = manifest_row
            .try_get("resource_id")
            .map_err(|e| map_sqlx_err("read manifest resource_id", &e))?;
        let current_wk_ver = pg_i32_to_u32(
            manifest_row
                .try_get("current_key_version")
                .map_err(|e| map_sqlx_err("read manifest current_key_version", &e))?,
            "current_key_version",
        )?;
        let raw_epoch_status: String = manifest_row
            .try_get("wkek_epoch_status")
            .map_err(|e| map_sqlx_err("read manifest wkek_epoch_status", &e))?;
        let stale_reason: Option<String> = manifest_row
            .try_get("wkek_stale_reason")
            .map_err(|e| map_sqlx_err("read manifest wkek_stale_reason", &e))?;
        ensure_wkek_epoch_not_stale(
            workspace_id,
            WkekEpochStatus::from_db_str(&raw_epoch_status)?,
            stale_reason.as_deref(),
        )?;
        let ver_i32 = u32_to_pg_i32(current_wk_ver, "current_key_version")?;

        // H-4: When committing `strict_pq_hybrid`, reject if ANY envelope (active OR revoked)
        // at `(workspace_id, manifest_res_id, current_wk_ver)` used a classical wrap algorithm
        // (preventing HNDL-tainted WKEK epochs from being certified strict_pq_hybrid).
        if submission.commitment.wrap_posture.is_strict_pq_hybrid() {
            let alg_rows = sqlx::query(
                "SELECT DISTINCT wrap_algorithm \
                 FROM wrapped_key_envelopes \
                 WHERE workspace_id = $1 AND resource_id = $2 AND key_version = $3",
            )
            .bind(workspace_id.as_str())
            .bind(&manifest_res_id)
            .bind(ver_i32)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("inspect all envelope algorithms for wkek commitment", &e))?;
            for row in &alg_rows {
                let raw_alg: String = row
                    .try_get("wrap_algorithm")
                    .map_err(|e| map_sqlx_err("read wrapped_key_envelopes.wrap_algorithm", &e))?;
                if !parse_wrap_algorithm(&raw_alg)?.is_hybrid() {
                    return Err(ServerError::BadRequest {
                        code: "PQ_HYBRID_KEM_REQUIRED",
                        message: "cannot publish strict_pq_hybrid WKEK commitment for an epoch containing classical x25519 envelopes (active or revoked); rotate WKEK with hybrid envelopes first"
                            .to_owned(),
                    });
                }
            }
        }

        // Fetch active manifest envelopes at current_wk_ver (read-only snapshot under L1 + L2).
        let env_rows = sqlx::query(
            "SELECT envelope_id, workspace_id, resource_id, recipient_user_id, recipient_device_id, \
                    key_version, wrap_algorithm, payload_cipher_suite, ephemeral_public_key, kem_ciphertext, \
                    nonce, wrapped_key_ciphertext, integrity_tag, aad_context, status, created_at, revoked_at \
             FROM wrapped_key_envelopes \
             WHERE workspace_id = $1 AND resource_id = $2 AND key_version = $3 AND status = 'active' \
             ORDER BY recipient_device_id ASC",
        )
        .bind(workspace_id.as_str())
        .bind(&manifest_res_id)
        .bind(ver_i32)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("load active manifest envelopes for wkek commitment", &e))?;
        let active_envelopes: Vec<WrappedKeyEnvelopeRecord> = env_rows
            .iter()
            .map(parse_wrapped_envelope_row)
            .collect::<Result<_, _>>()?;

        // ADR-005 §3.4.1 Level 3b (strictly after Level 2 manifest lock, strictly before Level 4
        // device_public_keys): lock caller + all active manifest envelope recipient accounts in
        // sorted `user_id ASC` order `FOR SHARE` and verify Active status.
        let mut account_lock_set = BTreeSet::new();
        account_lock_set.insert(submission.caller_user_id.as_str().to_owned());
        for env in &active_envelopes {
            account_lock_set.insert(env.recipient_user_id.as_str().to_owned());
        }
        let account_lock_ids: Vec<String> = account_lock_set.into_iter().collect();
        let account_rows = sqlx::query(
            "SELECT user_id, status \
             FROM accounts \
             WHERE user_id = ANY($1) \
             ORDER BY user_id ASC \
             FOR SHARE",
        )
        .bind(&account_lock_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock accounts FOR SHARE for wkek commitment", &e))?;
        let mut account_statuses: HashMap<String, AccountStatus> =
            HashMap::with_capacity(account_rows.len());
        for row in &account_rows {
            let uid: String = row
                .try_get("user_id")
                .map_err(|e| map_sqlx_err("read locked account user_id", &e))?;
            let raw_status: String = row
                .try_get("status")
                .map_err(|e| map_sqlx_err("read locked account status", &e))?;
            account_statuses.insert(uid, AccountStatus::from_db_str(&raw_status)?);
        }
        let caller_status = account_statuses
            .get(submission.caller_user_id.as_str())
            .copied()
            .ok_or_else(|| ServerError::NotFound("caller account not found".to_owned()))?;
        if caller_status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: caller_status,
            });
        }

        let role_rows = sqlx::query(
            "SELECT DISTINCT user_id \
             FROM workspace_roles \
             WHERE workspace_id = $1 AND resource_id = '' AND revoked_at IS NULL",
        )
        .bind(workspace_id.as_str())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("load active workspace members for wkek commitment", &e))?;
        let mut active_member_set: HashSet<String> = HashSet::with_capacity(role_rows.len());
        for row in &role_rows {
            let uid: String = row
                .try_get("user_id")
                .map_err(|e| map_sqlx_err("read active workspace member user_id", &e))?;
            if account_statuses.get(uid.as_str()) == Some(&AccountStatus::Active) {
                active_member_set.insert(uid);
            }
        }

        // Level 4: Lock all recipient devices + optional signer_device_id in `device_id ASC` order FOR SHARE.
        let mut dev_id_set = BTreeSet::new();
        for env in &active_envelopes {
            dev_id_set.insert(env.recipient_device_id.as_str().to_owned());
        }
        if let Some(signer_dev) = submission.commitment.signer_device_id.as_ref() {
            dev_id_set.insert(signer_dev.clone());
        }
        let dev_ids: Vec<String> = dev_id_set.into_iter().collect();
        let dev_rows = if dev_ids.is_empty() {
            Vec::new()
        } else {
            sqlx::query(
                "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                        algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
                 FROM device_public_keys \
                 WHERE device_id = ANY($1) \
                 ORDER BY device_id ASC \
                 FOR SHARE",
            )
            .bind(&dev_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock device_public_keys for wkek commitment", &e))?
        };
        let mut locked_devices = HashMap::with_capacity(dev_rows.len());
        for row in &dev_rows {
            let rec = parse_device_key_row(row)?;
            locked_devices.insert(rec.device_id.as_str().to_owned(), rec);
        }

        // H-4: Verify every active envelope targets an active device of an active workspace member.
        for env in &active_envelopes {
            if !active_member_set.contains(env.recipient_user_id.as_str()) {
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_CONFLICT",
                    message: format!(
                        "active manifest envelope recipient `{}` is not an active workspace member",
                        env.recipient_user_id
                    ),
                });
            }
            let dev = locked_devices
                .get(env.recipient_device_id.as_str())
                .ok_or_else(|| ServerError::Conflict {
                    code: "WKEK_COMMITMENT_CONFLICT",
                    message: format!(
                        "active manifest envelope recipient device `{}` not found",
                        env.recipient_device_id
                    ),
                })?;
            if dev.user_id != env.recipient_user_id || dev.status != DeviceKeyStatus::Active {
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_CONFLICT",
                    message: format!(
                        "active manifest envelope recipient device `{}` is not an active device of `{}`",
                        env.recipient_device_id, env.recipient_user_id
                    ),
                });
            }
        }

        let persisted = pg_verify_and_insert_wkek_commitment_tx(
            &mut tx,
            workspace_id,
            current_wk_ver,
            &active_envelopes,
            &locked_devices,
            &submission,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit store_wkek_epoch_commitment tx", &e))?;
        Ok(persisted)
    }

    async fn create_resource_with_envelopes_and_commitment(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        self.create_resource_with_envelopes_and_blob_commitment(
            resource,
            envelopes,
            commitment,
            require_signed_rosters,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn create_resource_with_envelopes_and_blob_commitment(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        if envelopes.is_empty() {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: "at least one wrapped key envelope is required".to_owned(),
            });
        }
        validate_classification_tags(&resource.classification_tags)?;
        validate_opaque_resource_wkek_state(&resource)?;
        validate_opaque_resource_commitment_state(&resource)?;
        if resource.is_blob_committed() || resource.current_revision != 1 {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "initial resource creation must pass uncommitted defaults (current_revision = 1) and supply commitments via blob_commitment".to_owned(),
            });
        }

        let is_manifest = is_workspace_manifest_resource_id(resource.resource_id.as_str());
        if !is_manifest && commitment.is_some() {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: "wkek_commitment is only permitted on workspace manifest resources"
                    .to_owned(),
            });
        }
        if let Some(sub) = blob_commitment.as_ref() {
            if sub.revision != 1 {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "initial resource create blob commitment must have revision = 1"
                        .to_owned(),
                });
            }
            if sub.expected_revision.is_some() {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "expected_revision is not permitted on resource create".to_owned(),
                });
            }
            let _ = blob_commitment_u64_to_pg_i64(sub.authority_seq, "commitment_authority_seq")?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_root_generation,
                "commitment_signer_root_generation",
            )?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_roster_seq,
                "commitment_signer_roster_seq",
            )?;
        }

        let mut seen_devices = HashSet::with_capacity(envelopes.len());
        let mut seen_ids = HashSet::with_capacity(envelopes.len());
        for env in &envelopes {
            if env.workspace_id != resource.workspace_id || env.resource_id != resource.resource_id
            {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WRAPPED_ENVELOPE",
                    message: "envelope workspace_id and resource_id must match target resource"
                        .to_owned(),
                });
            }
            if env.key_version != resource.current_key_version {
                return Err(ServerError::Conflict {
                    code: "KEY_VERSION_MISMATCH",
                    message: format!(
                        "envelope key_version {} does not match resource key_version {}",
                        env.key_version, resource.current_key_version
                    ),
                });
            }
            if !seen_devices.insert(env.recipient_device_id.as_str().to_owned()) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_VERSION_CONFLICT",
                    message: "duplicate recipient_device_id in envelope batch".to_owned(),
                });
            }
            if !seen_ids.insert(env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_wrapped_envelope(env)?;
        }
        let mut envelopes = envelopes;
        envelopes.sort_by(|a, b| {
            a.recipient_device_id
                .as_str()
                .cmp(b.recipient_device_id.as_str())
        });

        let tags_json = serde_json::to_string(&resource.classification_tags)
            .map_err(|e| ServerError::Internal(format!("serialize classification tags: {e}")))?;
        let ver_i32 = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin create_resource_with_envelopes tx", &e))?;

        if is_manifest {
            // Level 1 (ADR-005 §3.4.1, H-2): serialize workspace_roles before Level 2 manifest creation.
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(workspace_role_lock_key(&resource.workspace_id))
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err(
                        "acquire workspace role advisory lock for manifest creation",
                        &e,
                    )
                })?;
        }

        pg_ensure_no_conflicting_manifest_alias_tx(
            &mut tx,
            &resource.workspace_id,
            &resource.resource_id,
        )
        .await?;

        // Two-step L2/L3 insert with NULL commitment FK columns first, then L3b -> L4 -> L5
        // update after accounts & devices are locked in sorted order (0 40P01 deadlocks!).
        let row = sqlx::query(concat!(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at, \
              wkek_epoch_status, wkek_stale_reason, wkek_stale_since) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11) \
             RETURNING ",
            opaque_resource_select_cols!()
        ))
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.current_blob_id.as_str())
        .bind(ver_i32)
        .bind(&tags_json)
        .bind(resource.created_by.as_str())
        .bind(resource.created_at)
        .bind(resource.updated_at)
        .bind(resource.wkek_epoch_status.as_db_str())
        .bind(resource.wkek_stale_reason.as_deref())
        .bind(resource.wkek_stale_since)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| {
            map_opaque_resource_insert_err("create_resource_with_envelopes insert resource", &err)
        })?;
        let mut created_resource = parse_opaque_resource_row(&row)?;

        let acct_statuses = if is_manifest {
            // Level 3b (strictly after Level 2 manifest insert, strictly before Level 4 devices):
            // lock all envelope recipients + optional WKEK/blob commitment signers in sorted `user_id ASC` order.
            let mut extra_uids: Vec<&UserId> = Vec::new();
            if let Some(sub) = commitment.as_ref() {
                extra_uids.push(&sub.caller_user_id);
            }
            if let Some(sub) = blob_commitment.as_ref() {
                extra_uids.push(&sub.signer_user_id);
            }
            pg_verify_manifest_recipients_tx(
                &mut tx,
                &resource.workspace_id,
                &envelopes,
                &extra_uids,
            )
            .await?
        } else {
            // Level 3b (strictly after Level 3 doc insert, strictly before Level 4 devices).
            let mut acct_set: BTreeSet<String> = envelopes
                .iter()
                .map(|env| env.recipient_user_id.as_str().to_owned())
                .collect();
            if let Some(sub) = blob_commitment.as_ref() {
                acct_set.insert(sub.signer_user_id.as_str().to_owned());
            }
            let acct_ids: Vec<String> = acct_set.into_iter().collect();
            pg_lock_accounts_status_for_share_tx(
                &mut tx,
                &acct_ids,
                "lock recipient and signer accounts FOR SHARE for non-manifest create",
            )
            .await?
        };

        // Phase 1 (Level 4, strictly `device_id ASC`, BEFORE any Level 5 insert):
        let mut locked_devices = HashMap::new();
        if (is_manifest && commitment.is_some()) || blob_commitment.is_some() {
            let mut dev_id_set = BTreeSet::new();
            for env in &envelopes {
                dev_id_set.insert(env.recipient_device_id.as_str().to_owned());
            }
            if let Some(sub) = commitment.as_ref()
                && let Some(signer_dev) = sub.commitment.signer_device_id.as_ref()
            {
                dev_id_set.insert(signer_dev.clone());
            }
            if let Some(sub) = blob_commitment.as_ref() {
                dev_id_set.insert(sub.signer_device_id.as_str().to_owned());
            }
            let dev_ids: Vec<String> = dev_id_set.into_iter().collect();
            locked_devices = pg_lock_devices_for_share_tx(
                &mut tx,
                &dev_ids,
                "lock device_public_keys for resource create",
            )
            .await?;
            for env in &envelopes {
                let dev = locked_devices
                    .get(env.recipient_device_id.as_str())
                    .ok_or_else(|| {
                        ServerError::NotFound("recipient device key not found".to_owned())
                    })?;
                if dev.user_id != env.recipient_user_id {
                    return Err(ServerError::Conflict {
                        code: "DEVICE_OWNERSHIP_MISMATCH",
                        message: "recipient_device_id does not belong to recipient_user_id"
                            .to_owned(),
                    });
                }
                if dev.status != DeviceKeyStatus::Active {
                    return Err(ServerError::Conflict {
                        code: "DEVICE_KEY_REVOKED",
                        message: "cannot store wrapped key envelope for a revoked device"
                            .to_owned(),
                    });
                }
                validate_envelope_device_algorithm_compatibility(
                    dev.algorithm,
                    env.wrap_algorithm,
                )?;
            }
        } else {
            for env in &envelopes {
                pg_verify_active_device_tx(
                    &mut tx,
                    &env.recipient_user_id,
                    &env.recipient_device_id,
                    env.wrap_algorithm,
                )
                .await?;
            }
        }

        // Phase 2 (Level 5, strictly AFTER all Level 4 locks are held):
        let mut persisted_envelopes = Vec::with_capacity(envelopes.len());
        for env in &envelopes {
            persisted_envelopes.push(pg_insert_envelope_tx(&mut tx, env).await?);
        }

        let persisted_commitment = if is_manifest {
            if let Some(sub) = commitment.as_ref() {
                Some(
                    pg_verify_and_insert_wkek_commitment_tx(
                        &mut tx,
                        &resource.workspace_id,
                        created_resource.current_key_version,
                        &persisted_envelopes,
                        &locked_devices,
                        sub,
                    )
                    .await?,
                )
            } else if require_signed_rosters {
                let has_auth: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM workspace_authority_statements WHERE workspace_id = $1)",
                )
                .bind(resource.workspace_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check workspace authority on manifest create", &e))?;
                if !has_auth {
                    return Err(ServerError::Conflict {
                        code: "SIGNED_AUTHORITY_REQUIRED",
                        message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a genesis WorkspaceAuthorityStatement before creating the workspace manifest".to_owned(),
                    });
                }
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_REQUIRED",
                    message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a signed wkek_commitment on workspace manifest creation".to_owned(),
                });
            } else {
                // H-3: Per-workspace one-way WKEK commitment ratchet even when VEIL_REQUIRE_SIGNED_ROSTERS=false.
                let target_ver_i32 =
                    u32_to_pg_i32(created_resource.current_key_version, "current_key_version")?;
                let ratchet_triggered: bool = sqlx::query_scalar(
                    "SELECT \
                       EXISTS (SELECT 1 FROM workspace_wkek_epoch_commitments WHERE workspace_id = $1) \
                       OR EXISTS ( \
                         SELECT 1 FROM workspace_authority_statements \
                         WHERE workspace_id = $1 AND authority_seq = 1 AND $2 >= genesis_wk_version \
                       )",
                )
                .bind(resource.workspace_id.as_str())
                .bind(target_ver_i32)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check wkek commitment ratchet on manifest create", &e))?;
                if ratchet_triggered {
                    return Err(ServerError::Conflict {
                        code: "WKEK_COMMITMENT_REQUIRED",
                        message: "workspace already participates in signed authority / WKEK epoch commitments; a signed wkek_commitment is required on manifest creation".to_owned(),
                    });
                }
                None
            }
        } else {
            None
        };

        if let Some(sub) = blob_commitment.as_ref() {
            pg_ensure_signer_account_active(&acct_statuses, &sub.signer_user_id)?;
            pg_verify_blob_commitment_tx(
                &mut tx,
                &resource.workspace_id,
                &resource.resource_id,
                created_resource.current_key_version,
                &created_resource.current_blob_id,
                [0u8; 32],
                sub,
                is_manifest,
                locked_devices.get(sub.signer_device_id.as_str()),
            )
            .await?;
            created_resource = pg_apply_blob_commitment_tx(
                &mut tx,
                &resource.workspace_id,
                &resource.resource_id,
                [0u8; 32],
                sub,
            )
            .await?;
        } else if require_blob_commitments {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "VEIL_REQUIRE_BLOB_COMMITMENTS=true requires a signed BlobFreshnessCommitment on resource creation".to_owned(),
            });
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit create_resource_with_envelopes tx", &e))?;
        Ok((created_resource, persisted_envelopes, persisted_commitment))
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys_with_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        now: DateTime<Utc>,
    ) -> Result<(KeyRotationResult, Option<WkekEpochCommitmentRecord>), ServerError> {
        self.rotate_resource_keys_with_blob_commitment(
            workspace_id,
            resource_id,
            new_blob_id,
            new_key_version,
            expected_current_key_version,
            new_envelopes,
            strict_pq,
            commitment,
            require_signed_rosters,
            None,
            false,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn rotate_resource_keys_with_blob_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        commitment: Option<WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<(KeyRotationResult, Option<WkekEpochCommitmentRecord>), ServerError> {
        let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
        if !is_manifest && commitment.is_some() {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: "wkek_commitment is only permitted on workspace manifest rotations"
                    .to_owned(),
            });
        }

        let mut seen_devices = HashSet::with_capacity(new_envelopes.len());
        let mut seen_ids = HashSet::with_capacity(new_envelopes.len());
        for env in &new_envelopes {
            if env.workspace_id != *workspace_id
                || env.resource_id != *resource_id
                || env.key_version != new_key_version
            {
                return Err(ServerError::BadRequest {
                    code: "ENVELOPE_ROTATION_MISMATCH",
                    message:
                        "all rotated envelopes must match target workspace, resource, and key_version"
                            .to_owned(),
                });
            }
            if !seen_devices.insert(env.recipient_device_id.as_str().to_owned()) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_VERSION_CONFLICT",
                    message: "duplicate recipient_device_id in key rotation batch".to_owned(),
                });
            }
            if !seen_ids.insert(env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_wrapped_envelope(env)?;
            if !is_manifest && strict_pq && !env.wrap_algorithm.is_hybrid() {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message:
                        "strict Post-Quantum key rotation requires x25519-mlkem768 hybrid wrapped key envelopes"
                            .to_owned(),
                });
            }
        }
        let mut new_envelopes = new_envelopes;
        new_envelopes.sort_by(|a, b| {
            a.recipient_device_id
                .as_str()
                .cmp(b.recipient_device_id.as_str())
        });

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin rotate_resource_keys tx", &e))?;

        // Level 1 (manifest only): serialize against workspace role grants/revocations.
        if is_manifest {
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(workspace_role_lock_key(workspace_id))
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err(
                        "acquire workspace role advisory lock for manifest rotation",
                        &e,
                    )
                })?;
        }

        // Level 2/3: lock opaque resource row exclusively.
        let res_row = sqlx::query(
            "SELECT current_key_version, current_blob_sha256, current_revision, commitment_authority_seq \
             FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock opaque_resources for rotation", &e))?
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;

        let current_ver = pg_i32_to_u32(
            res_row
                .try_get("current_key_version")
                .map_err(|e| map_sqlx_err("read current_key_version", &e))?,
            "current_key_version",
        )?;
        let old_blob_sha256: Option<[u8; 32]> = res_row
            .try_get::<Option<Vec<u8>>, _>("current_blob_sha256")
            .map_err(|e| map_sqlx_err("read current_blob_sha256", &e))?
            .as_deref()
            .map(|b| pg_bytes_to_array::<32>(b, "opaque_resources.current_blob_sha256"))
            .transpose()?;
        let old_revision = pg_i64_to_u64(
            res_row
                .try_get("current_revision")
                .map_err(|e| map_sqlx_err("read current_revision", &e))?,
            "opaque_resources.current_revision",
        )?;
        let old_authority_seq = res_row
            .try_get::<Option<i64>, _>("commitment_authority_seq")
            .map_err(|e| map_sqlx_err("read commitment_authority_seq", &e))?
            .map(|v| pg_i64_to_u64(v, "opaque_resources.commitment_authority_seq"))
            .transpose()?;

        if let Some(expected_current) = expected_current_key_version
            && expected_current != current_ver
        {
            return Err(ServerError::Conflict {
                code: if is_manifest {
                    "STALE_WORKSPACE_KEY_VERSION"
                } else {
                    "KEY_VERSION_CONFLICT"
                },
                message: format!(
                    "expected current_key_version {expected_current}, but server has {current_ver}"
                ),
            });
        }
        validate_exact_next_key_version(current_ver, new_key_version, is_manifest)?;
        let ver_i32 = u32_to_pg_i32(new_key_version, "new_key_version")?;

        let mut locked_device_records: HashMap<String, DevicePublicKeyRecord> = HashMap::new();

        // Level 3b + Level 4 (STRICTLY AFTER Level 2 manifest lock and STRICTLY BEFORE any Level 5 mutation!):
        let account_statuses = if is_manifest {
            let role_rows = sqlx::query(
                "SELECT DISTINCT user_id \
                 FROM workspace_roles \
                 WHERE workspace_id = $1 \
                   AND resource_id = '' \
                   AND revoked_at IS NULL \
                 ORDER BY user_id ASC",
            )
            .bind(workspace_id.as_str())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("query workspace role members for manifest rotation", &e))?;

            let mut role_member_ids = BTreeSet::new();
            for row in role_rows {
                let uid: String = row
                    .try_get("user_id")
                    .map_err(|e| map_sqlx_err("read workspace role user_id", &e))?;
                role_member_ids.insert(uid);
            }

            let mut account_lock_set = role_member_ids.clone();
            for env in &new_envelopes {
                account_lock_set.insert(env.recipient_user_id.as_str().to_owned());
            }
            if let Some(sub) = commitment.as_ref() {
                account_lock_set.insert(sub.caller_user_id.as_str().to_owned());
            }
            if let Some(sub) = blob_commitment.as_ref() {
                account_lock_set.insert(sub.signer_user_id.as_str().to_owned());
            }
            let account_lock_ids: Vec<String> = account_lock_set.into_iter().collect();
            let account_statuses = pg_lock_accounts_status_for_share_tx(
                &mut tx,
                &account_lock_ids,
                "lock accounts FOR SHARE for manifest rotation",
            )
            .await?;

            let active_member_user_ids: Vec<String> = role_member_ids
                .into_iter()
                .filter(|uid| account_statuses.get(uid) == Some(&AccountStatus::Active))
                .collect();
            let active_member_set: HashSet<&str> =
                active_member_user_ids.iter().map(String::as_str).collect();

            for env in &new_envelopes {
                if !active_member_set.contains(env.recipient_user_id.as_str()) {
                    return Err(ServerError::Conflict {
                        code: "RECIPIENT_NOT_IN_WORKSPACE",
                        message: format!(
                            "recipient `{}` does not hold an active workspace-level role in `{workspace_id}`",
                            env.recipient_user_id
                        ),
                    });
                }
            }

            let mut submitted_device_ids: Vec<String> = new_envelopes
                .iter()
                .map(|env| env.recipient_device_id.as_str().to_owned())
                .collect();
            if let Some(sub) = commitment.as_ref()
                && let Some(signer_dev) = sub.commitment.signer_device_id.as_ref()
            {
                submitted_device_ids.push(signer_dev.clone());
            }
            if let Some(sub) = blob_commitment.as_ref() {
                submitted_device_ids.push(sub.signer_device_id.as_str().to_owned());
            }
            let device_rows = sqlx::query(
                "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, public_key_ed25519, \
                        algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
                 FROM device_public_keys \
                 WHERE (user_id = ANY($1) AND status = 'active') \
                    OR device_id = ANY($2) \
                 ORDER BY device_id ASC \
                 FOR SHARE",
            )
            .bind(&active_member_user_ids)
            .bind(&submitted_device_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("lock device_public_keys for manifest rotation", &e))?;

            let mut required_active_devices: Vec<(String, String, DevicePublicKeyAlgorithm)> =
                Vec::new();
            for row in &device_rows {
                let rec = parse_device_key_row(row)?;
                if rec.status == DeviceKeyStatus::Active
                    && active_member_set.contains(rec.user_id.as_str())
                {
                    required_active_devices.push((
                        rec.user_id.as_str().to_owned(),
                        rec.device_id.as_str().to_owned(),
                        rec.algorithm,
                    ));
                }
                locked_device_records.insert(rec.device_id.as_str().to_owned(), rec);
            }

            if strict_pq {
                let blocking_classical: Vec<String> = required_active_devices
                    .iter()
                    .filter(|(_, _, algo)| *algo == DevicePublicKeyAlgorithm::X25519)
                    .map(|(uid, did, _)| format!("{uid}/{did}"))
                    .collect();
                if !blocking_classical.is_empty() {
                    return Err(ServerError::Conflict {
                        code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
                        message: format!(
                            "cannot complete strict Post-Quantum manifest rotation for workspace `{workspace_id}` while active workspace members hold active classical x25519 devices: {}; revoke or upgrade those devices first",
                            blocking_classical.join(", ")
                        ),
                    });
                }
                if new_envelopes
                    .iter()
                    .any(|env| !env.wrap_algorithm.is_hybrid())
                {
                    return Err(ServerError::BadRequest {
                        code: "PQ_HYBRID_KEM_REQUIRED",
                        message:
                            "strict Post-Quantum key rotation requires x25519-mlkem768 hybrid wrapped key envelopes"
                                .to_owned(),
                    });
                }
            }

            for env in &new_envelopes {
                let rec = locked_device_records
                    .get(env.recipient_device_id.as_str())
                    .ok_or_else(|| {
                        ServerError::NotFound("recipient device key not found".to_owned())
                    })?;
                if rec.user_id != env.recipient_user_id {
                    return Err(ServerError::Conflict {
                        code: "DEVICE_OWNERSHIP_MISMATCH",
                        message: "recipient_device_id does not belong to recipient_user_id"
                            .to_owned(),
                    });
                }
                if rec.status != DeviceKeyStatus::Active {
                    return Err(ServerError::Conflict {
                        code: "DEVICE_KEY_REVOKED",
                        message: "cannot store wrapped key envelope for a revoked device"
                            .to_owned(),
                    });
                }
                validate_envelope_device_algorithm_compatibility(
                    rec.algorithm,
                    env.wrap_algorithm,
                )?;
            }

            let submitted_devices: HashSet<&str> = new_envelopes
                .iter()
                .map(|env| env.recipient_device_id.as_str())
                .collect();
            let missing_devices: Vec<String> = required_active_devices
                .iter()
                .filter(|(_, did, _)| !submitted_devices.contains(did.as_str()))
                .map(|(uid, did, _)| format!("{uid}/{did}"))
                .collect();
            if !missing_devices.is_empty() {
                return Err(ServerError::Conflict {
                    code: "ROTATION_ROSTER_INCOMPLETE",
                    message: format!(
                        "manifest rotation for workspace `{workspace_id}` must wrap the new WKEK for 100% of active member devices; missing active devices: {}",
                        missing_devices.join(", ")
                    ),
                });
            }

            if new_envelopes.is_empty() {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WRAPPED_ENVELOPE",
                    message: "manifest rotation requires at least one wrapped key envelope"
                        .to_owned(),
                });
            }
            account_statuses
        } else {
            // Level 3b (strictly after Level 3 doc lock, strictly before Level 4 devices).
            let mut acct_set: BTreeSet<String> = new_envelopes
                .iter()
                .map(|env| env.recipient_user_id.as_str().to_owned())
                .collect();
            if let Some(sub) = blob_commitment.as_ref() {
                acct_set.insert(sub.signer_user_id.as_str().to_owned());
            }
            let acct_ids: Vec<String> = acct_set.into_iter().collect();
            let acct_statuses = pg_lock_accounts_status_for_share_tx(
                &mut tx,
                &acct_ids,
                "lock recipient and signer accounts FOR SHARE for non-manifest rotation",
            )
            .await?;
            if let Some(sub) = blob_commitment.as_ref() {
                let mut dev_id_set: BTreeSet<String> = new_envelopes
                    .iter()
                    .map(|env| env.recipient_device_id.as_str().to_owned())
                    .collect();
                dev_id_set.insert(sub.signer_device_id.as_str().to_owned());
                let dev_ids: Vec<String> = dev_id_set.into_iter().collect();
                locked_device_records = pg_lock_devices_for_share_tx(
                    &mut tx,
                    &dev_ids,
                    "lock device_public_keys for non-manifest rotation",
                )
                .await?;
                for env in &new_envelopes {
                    let rec = locked_device_records
                        .get(env.recipient_device_id.as_str())
                        .ok_or_else(|| {
                            ServerError::NotFound("recipient device key not found".to_owned())
                        })?;
                    if rec.user_id != env.recipient_user_id {
                        return Err(ServerError::Conflict {
                            code: "DEVICE_OWNERSHIP_MISMATCH",
                            message: "recipient_device_id does not belong to recipient_user_id"
                                .to_owned(),
                        });
                    }
                    if rec.status != DeviceKeyStatus::Active {
                        return Err(ServerError::Conflict {
                            code: "DEVICE_KEY_REVOKED",
                            message: "cannot store wrapped key envelope for a revoked device"
                                .to_owned(),
                        });
                    }
                    validate_envelope_device_algorithm_compatibility(
                        rec.algorithm,
                        env.wrap_algorithm,
                    )?;
                }
            } else {
                for env in &new_envelopes {
                    pg_verify_active_device_tx(
                        &mut tx,
                        &env.recipient_user_id,
                        &env.recipient_device_id,
                        env.wrap_algorithm,
                    )
                    .await?;
                }
            }
            acct_statuses
        };

        // Phase 2 (Level 5, strictly AFTER all Level 4 locks are held):
        let revoked_previous_envelopes = sqlx::query(
            "WITH locked AS MATERIALIZED ( \
                 SELECT envelope_id FROM wrapped_key_envelopes \
                 WHERE workspace_id = $1 AND resource_id = $2 AND key_version < $3 AND status = 'active' \
                 ORDER BY envelope_id ASC \
                 FOR UPDATE \
             ) \
             UPDATE wrapped_key_envelopes e \
             SET status = 'revoked', revoked_at = $4 \
             FROM locked \
             WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(ver_i32)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke prior version envelopes", &e))?
        .rows_affected();

        let revoked_previous_workspace_wrapped_deks = sqlx::query(
            "UPDATE workspace_wrapped_deks SET status = 'revoked', revoked_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 AND key_version < $3 AND status = 'active'",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(ver_i32)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke prior version workspace_wrapped_deks", &e))?
        .rows_affected();

        let mut persisted_new_envelopes = Vec::with_capacity(new_envelopes.len());
        for env in &new_envelopes {
            persisted_new_envelopes.push(pg_insert_envelope_tx(&mut tx, env).await?);
        }

        let persisted_commitment = if is_manifest {
            if let Some(sub) = commitment.as_ref() {
                Some(
                    pg_verify_and_insert_wkek_commitment_tx(
                        &mut tx,
                        workspace_id,
                        new_key_version,
                        &persisted_new_envelopes,
                        &locked_device_records,
                        sub,
                    )
                    .await?,
                )
            } else if require_signed_rosters {
                let has_auth: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM workspace_authority_statements WHERE workspace_id = $1)",
                )
                .bind(workspace_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check workspace authority on manifest rotate", &e))?;
                if !has_auth {
                    return Err(ServerError::Conflict {
                        code: "SIGNED_AUTHORITY_REQUIRED",
                        message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a WorkspaceAuthorityStatement before rotating the workspace manifest".to_owned(),
                    });
                }
                return Err(ServerError::Conflict {
                    code: "WKEK_COMMITMENT_REQUIRED",
                    message: "VEIL_REQUIRE_SIGNED_ROSTERS=true requires a signed wkek_commitment on workspace manifest rotation".to_owned(),
                });
            } else {
                // H-3: Per-workspace one-way WKEK commitment ratchet even when VEIL_REQUIRE_SIGNED_ROSTERS=false.
                let ratchet_triggered: bool = sqlx::query_scalar(
                    "SELECT \
                       EXISTS (SELECT 1 FROM workspace_wkek_epoch_commitments WHERE workspace_id = $1) \
                       OR EXISTS ( \
                         SELECT 1 FROM workspace_authority_statements \
                         WHERE workspace_id = $1 AND authority_seq = 1 AND $2 >= genesis_wk_version \
                       )",
                )
                .bind(workspace_id.as_str())
                .bind(ver_i32)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check wkek commitment ratchet on manifest rotate", &e))?;
                if ratchet_triggered {
                    return Err(ServerError::Conflict {
                        code: "WKEK_COMMITMENT_REQUIRED",
                        message: "workspace already participates in signed authority / WKEK epoch commitments; a signed wkek_commitment is required on manifest rotation".to_owned(),
                    });
                }
                None
            }
        } else {
            None
        };

        let verified_prev_sha = if let Some(sub) = blob_commitment.as_ref() {
            let prev_sha = evaluate_blob_commitment_transition(
                old_blob_sha256,
                old_revision,
                old_authority_seq,
                None,
                sub.expected_revision,
                sub.revision,
                sub.authority_seq,
                false,
            )?;
            pg_ensure_signer_account_active(&account_statuses, &sub.signer_user_id)?;
            pg_verify_blob_commitment_tx(
                &mut tx,
                workspace_id,
                resource_id,
                new_key_version,
                &new_blob_id,
                prev_sha,
                sub,
                is_manifest,
                locked_device_records.get(sub.signer_device_id.as_str()),
            )
            .await?;
            Some(prev_sha)
        } else if require_blob_commitments || old_blob_sha256.is_some() {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "a signed BlobFreshnessCommitment is required when rotating this resource"
                    .to_owned(),
            });
        } else {
            None
        };

        let updated_row = if let (Some(prev_sha), Some(sub)) =
            (verified_prev_sha, blob_commitment.as_ref())
        {
            let rev_i64 = blob_commitment_u64_to_pg_i64(sub.revision, "current_revision")?;
            let auth_seq_i64 =
                blob_commitment_u64_to_pg_i64(sub.authority_seq, "commitment_authority_seq")?;
            let root_gen_i64 = blob_commitment_u64_to_pg_i64(
                sub.signer_root_generation,
                "commitment_signer_root_generation",
            )?;
            let roster_seq_i64 = blob_commitment_u64_to_pg_i64(
                sub.signer_roster_seq,
                "commitment_signer_roster_seq",
            )?;
            let sql = if is_manifest {
                concat!(
                    "UPDATE opaque_resources \
                     SET current_blob_id = $3, current_key_version = $4, updated_at = $5, \
                         wkek_epoch_status = 'active', wkek_stale_reason = NULL, wkek_stale_since = NULL, \
                         current_blob_sha256 = $6, prev_blob_sha256 = $7, current_revision = $8, \
                         commitment_authority_seq = $9, commitment_signer_user_id = $10, \
                         commitment_signer_root_generation = $11, commitment_signer_roster_seq = $12, \
                         commitment_signer_device_id = $13, commitment_signature_algorithm = $14, \
                         commitment_signature = $15, commitment_pq_signature = $16 \
                     WHERE workspace_id = $1 AND resource_id = $2 \
                     RETURNING ",
                    opaque_resource_select_cols!()
                )
            } else {
                concat!(
                    "UPDATE opaque_resources \
                     SET current_blob_id = $3, current_key_version = $4, updated_at = $5, \
                         current_blob_sha256 = $6, prev_blob_sha256 = $7, current_revision = $8, \
                         commitment_authority_seq = $9, commitment_signer_user_id = $10, \
                         commitment_signer_root_generation = $11, commitment_signer_roster_seq = $12, \
                         commitment_signer_device_id = $13, commitment_signature_algorithm = $14, \
                         commitment_signature = $15, commitment_pq_signature = $16 \
                     WHERE workspace_id = $1 AND resource_id = $2 \
                     RETURNING ",
                    opaque_resource_select_cols!()
                )
            };
            sqlx::query(sql)
                .bind(workspace_id.as_str())
                .bind(resource_id.as_str())
                .bind(new_blob_id.as_str())
                .bind(ver_i32)
                .bind(now)
                .bind(sub.blob_sha256.as_slice())
                .bind(prev_sha.as_slice())
                .bind(rev_i64)
                .bind(auth_seq_i64)
                .bind(sub.signer_user_id.as_str())
                .bind(root_gen_i64)
                .bind(roster_seq_i64)
                .bind(sub.signer_device_id.as_str())
                .bind(sub.signature_algorithm.as_str())
                .bind(sub.signature.as_slice())
                .bind(sub.pq_signature.as_deref())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err(
                        "advance opaque_resource key_version and blob commitment",
                        &e,
                    )
                })?
        } else if is_manifest {
            sqlx::query(concat!(
                "UPDATE opaque_resources \
                 SET current_blob_id = $3, current_key_version = $4, updated_at = $5, \
                     wkek_epoch_status = 'active', wkek_stale_reason = NULL, wkek_stale_since = NULL \
                 WHERE workspace_id = $1 AND resource_id = $2 \
                 RETURNING ",
                opaque_resource_select_cols!()
            ))
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .bind(new_blob_id.as_str())
            .bind(ver_i32)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("advance manifest opaque_resource key_version", &e))?
        } else {
            sqlx::query(concat!(
                "UPDATE opaque_resources \
                 SET current_blob_id = $3, current_key_version = $4, updated_at = $5 \
                 WHERE workspace_id = $1 AND resource_id = $2 \
                 RETURNING ",
                opaque_resource_select_cols!()
            ))
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .bind(new_blob_id.as_str())
            .bind(ver_i32)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("advance opaque_resource key_version", &e))?
        };
        let final_resource = parse_opaque_resource_row(&updated_row)?;

        let stored_new_envelopes = u64::try_from(persisted_new_envelopes.len()).unwrap_or(u64::MAX);
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit rotate_resource_keys tx", &e))?;

        Ok((
            KeyRotationResult {
                resource: final_resource,
                revoked_previous_envelopes,
                stored_new_envelopes,
                revoked_previous_workspace_wrapped_deks,
                workspace_wrapped_dek: None,
            },
            persisted_commitment,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn create_resource_with_workspace_wrapped_dek_and_commitment(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        validate_classification_tags(&resource.classification_tags)?;
        validate_opaque_resource_wkek_state(&resource)?;
        validate_opaque_resource_commitment_state(&resource)?;
        if resource.is_blob_committed() || resource.current_revision != 1 {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "initial resource creation must pass uncommitted defaults (current_revision = 1) and supply commitments via blob_commitment".to_owned(),
            });
        }
        validate_workspace_wrapped_dek(&wrapped_dek)?;
        ensure_active_workspace_wrapped_dek_status(&wrapped_dek)?;
        if wrapped_dek.workspace_id != resource.workspace_id
            || wrapped_dek.resource_id != resource.resource_id
        {
            return Err(ServerError::BadRequest {
                code: "INVALID_WORKSPACE_WRAPPED_DEK",
                message:
                    "workspace_wrapped_dek workspace_id and resource_id must match target resource"
                        .to_owned(),
            });
        }
        if wrapped_dek.key_version != resource.current_key_version {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_MISMATCH",
                message: format!(
                    "workspace_wrapped_dek key_version {} does not match resource key_version {}",
                    wrapped_dek.key_version, resource.current_key_version
                ),
            });
        }
        if let Some(sub) = blob_commitment.as_ref() {
            if sub.revision != 1 {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "initial resource create blob commitment must have revision = 1"
                        .to_owned(),
                });
            }
            if sub.expected_revision.is_some() {
                return Err(ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "expected_revision is not permitted on resource create".to_owned(),
                });
            }
            let _ = blob_commitment_u64_to_pg_i64(sub.authority_seq, "commitment_authority_seq")?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_root_generation,
                "commitment_signer_root_generation",
            )?;
            let _ = blob_commitment_u64_to_pg_i64(
                sub.signer_roster_seq,
                "commitment_signer_roster_seq",
            )?;
        } else if require_blob_commitments {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "VEIL_REQUIRE_BLOB_COMMITMENTS=true requires a signed BlobFreshnessCommitment on resource creation".to_owned(),
            });
        }

        let tags_json = serde_json::to_string(&resource.classification_tags)
            .map_err(|e| ServerError::Internal(format!("serialize classification tags: {e}")))?;
        let ver_i32 = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;

        let mut tx =
            self.pool.begin().await.map_err(|e| {
                map_sqlx_err("begin create_resource_with_workspace_wrapped_dek tx", &e)
            })?;

        // Level 2: lock manifest row FOR SHARE before Level 3 doc insert.
        let manifest_state =
            pg_lock_workspace_manifest_epoch_tx(&mut tx, &resource.workspace_id).await?;
        validate_wk_version_against_manifest(
            manifest_state.as_ref().map(|s| s.wk_version),
            wrapped_dek.wk_version,
        )?;
        if require_pq_hybrid_wkek {
            pg_ensure_wkek_pq_hybrid_only_tx(
                &mut tx,
                &resource.workspace_id,
                wrapped_dek.wk_version,
            )
            .await?;
        }
        if enforce_stale_wkek && let Some(ref epoch) = manifest_state {
            ensure_wkek_epoch_not_stale(
                &resource.workspace_id,
                epoch.status,
                epoch.stale_reason.as_deref(),
            )?;
        }

        // Level 3: insert with NULL commitment FK columns first (L2 -> L3 -> L3b -> L4 -> L5).
        let row = sqlx::query(concat!(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at, \
              wkek_epoch_status, wkek_stale_reason, wkek_stale_since) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11) \
             RETURNING ",
            opaque_resource_select_cols!()
        ))
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.current_blob_id.as_str())
        .bind(ver_i32)
        .bind(&tags_json)
        .bind(resource.created_by.as_str())
        .bind(resource.created_at)
        .bind(resource.updated_at)
        .bind(resource.wkek_epoch_status.as_db_str())
        .bind(resource.wkek_stale_reason.as_deref())
        .bind(resource.wkek_stale_since)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| {
            map_opaque_resource_insert_err(
                "create_resource_with_workspace_wrapped_dek insert resource",
                &err,
            )
        })?;
        let mut created_resource = parse_opaque_resource_row(&row)?;

        // Level 3b + Level 4 (when blob_commitment provided).
        let (acct_statuses, locked_devices) = if let Some(sub) = blob_commitment.as_ref() {
            let acct_statuses = pg_lock_accounts_status_for_share_tx(
                &mut tx,
                &[sub.signer_user_id.as_str().to_owned()],
                "lock signer account FOR SHARE for team-pool create",
            )
            .await?;
            let locked_devices = pg_lock_devices_for_share_tx(
                &mut tx,
                &[sub.signer_device_id.as_str().to_owned()],
                "lock signer device FOR SHARE for team-pool create",
            )
            .await?;
            (acct_statuses, locked_devices)
        } else {
            (HashMap::new(), HashMap::new())
        };

        // Level 5: insert workspace_wrapped_dek and verify/apply blob commitment.
        let persisted_dek = pg_insert_workspace_wrapped_dek_tx(&mut tx, &wrapped_dek).await?;
        if let Some(sub) = blob_commitment.as_ref() {
            pg_ensure_signer_account_active(&acct_statuses, &sub.signer_user_id)?;
            pg_verify_blob_commitment_tx(
                &mut tx,
                &resource.workspace_id,
                &resource.resource_id,
                created_resource.current_key_version,
                &created_resource.current_blob_id,
                [0u8; 32],
                sub,
                false,
                locked_devices.get(sub.signer_device_id.as_str()),
            )
            .await?;
            created_resource = pg_apply_blob_commitment_tx(
                &mut tx,
                &resource.workspace_id,
                &resource.resource_id,
                [0u8; 32],
                sub,
            )
            .await?;
        }

        tx.commit().await.map_err(|e| {
            map_sqlx_err("commit create_resource_with_workspace_wrapped_dek tx", &e)
        })?;
        Ok((created_resource, persisted_dek))
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools
    )]
    async fn rotate_resource_workspace_wrapped_dek_and_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        blob_commitment: Option<BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        validate_workspace_wrapped_dek(&new_wrapped_dek)?;
        ensure_active_workspace_wrapped_dek_status(&new_wrapped_dek)?;
        if new_wrapped_dek.workspace_id != *workspace_id
            || new_wrapped_dek.resource_id != *resource_id
            || new_wrapped_dek.key_version != new_key_version
        {
            return Err(ServerError::BadRequest {
                code: "ENVELOPE_ROTATION_MISMATCH",
                message: "rotated workspace_wrapped_dek must match target workspace, resource, and key_version"
                    .to_owned(),
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin rotate_resource_workspace_wrapped_dek tx", &e))?;

        // Level 2 -> Level 3: lock manifest FOR SHARE, then doc FOR UPDATE.
        let manifest_state = pg_lock_workspace_manifest_epoch_tx(&mut tx, workspace_id).await?;

        let res_row = sqlx::query(
            "SELECT current_key_version, current_blob_sha256, current_revision, commitment_authority_seq \
             FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock opaque_resources for wrapped dek rotation", &e))?
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;

        let current_ver = pg_i32_to_u32(
            res_row
                .try_get("current_key_version")
                .map_err(|e| map_sqlx_err("read current_key_version", &e))?,
            "current_key_version",
        )?;
        let current_ver_i32 = u32_to_pg_i32(current_ver, "current_key_version")?;
        let old_blob_sha256: Option<[u8; 32]> = res_row
            .try_get::<Option<Vec<u8>>, _>("current_blob_sha256")
            .map_err(|e| map_sqlx_err("read current_blob_sha256", &e))?
            .as_deref()
            .map(|b| pg_bytes_to_array::<32>(b, "opaque_resources.current_blob_sha256"))
            .transpose()?;
        let old_revision = pg_i64_to_u64(
            res_row
                .try_get("current_revision")
                .map_err(|e| map_sqlx_err("read current_revision", &e))?,
            "opaque_resources.current_revision",
        )?;
        let old_authority_seq = res_row
            .try_get::<Option<i64>, _>("commitment_authority_seq")
            .map_err(|e| map_sqlx_err("read commitment_authority_seq", &e))?
            .map(|v| pg_i64_to_u64(v, "opaque_resources.commitment_authority_seq"))
            .transpose()?;

        if require_existing_team_pool {
            let has_active_team_pool = sqlx::query(
                "SELECT 1 FROM workspace_wrapped_deks \
                 WHERE workspace_id = $1 AND resource_id = $2 AND key_version = $3 AND status = 'active' \
                 LIMIT 1",
            )
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .bind(current_ver_i32)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("verify active team-pool workspace_wrapped_dek", &e))?
            .is_some();
            if !has_active_team_pool {
                return Err(ServerError::PolicyDenied {
                    code: "ROLE_INSUFFICIENT",
                    message: "editor lazy key rotation is only permitted on active team-pool workspace_wrapped_dek resources"
                        .to_owned(),
                });
            }
        }

        if let Some(expected_current) = expected_current_key_version
            && expected_current != current_ver
        {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_CONFLICT",
                message: format!(
                    "expected current_key_version {expected_current}, but server has {current_ver}"
                ),
            });
        }

        validate_wk_version_against_manifest(
            manifest_state.as_ref().map(|s| s.wk_version),
            new_wrapped_dek.wk_version,
        )?;
        if require_pq_hybrid_wkek {
            pg_ensure_wkek_pq_hybrid_only_tx(&mut tx, workspace_id, new_wrapped_dek.wk_version)
                .await?;
        }
        if enforce_stale_wkek && let Some(ref epoch) = manifest_state {
            ensure_wkek_epoch_not_stale(workspace_id, epoch.status, epoch.stale_reason.as_deref())?;
        }

        validate_exact_next_key_version(current_ver, new_key_version, false)?;
        let ver_i32 = u32_to_pg_i32(new_key_version, "new_key_version")?;

        let verified_prev_sha = if let Some(sub) = blob_commitment.as_ref() {
            Some(evaluate_blob_commitment_transition(
                old_blob_sha256,
                old_revision,
                old_authority_seq,
                None,
                sub.expected_revision,
                sub.revision,
                sub.authority_seq,
                false,
            )?)
        } else if require_blob_commitments || old_blob_sha256.is_some() {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "a signed BlobFreshnessCommitment is required when rotating this resource"
                    .to_owned(),
            });
        } else {
            None
        };

        // Level 3b + Level 4 (strictly before Level 5 mutations).
        let (acct_statuses, locked_devices) = if let Some(sub) = blob_commitment.as_ref() {
            let acct_statuses = pg_lock_accounts_status_for_share_tx(
                &mut tx,
                &[sub.signer_user_id.as_str().to_owned()],
                "lock signer account FOR SHARE for team-pool rotate",
            )
            .await?;
            let locked_devices = pg_lock_devices_for_share_tx(
                &mut tx,
                &[sub.signer_device_id.as_str().to_owned()],
                "lock signer device FOR SHARE for team-pool rotate",
            )
            .await?;
            (acct_statuses, locked_devices)
        } else {
            (HashMap::new(), HashMap::new())
        };

        // Level 5: verify blob commitment, revoke prior keys, insert new DEK, update opaque_resources.
        if let (Some(prev_sha), Some(sub)) = (verified_prev_sha, blob_commitment.as_ref()) {
            pg_ensure_signer_account_active(&acct_statuses, &sub.signer_user_id)?;
            pg_verify_blob_commitment_tx(
                &mut tx,
                workspace_id,
                resource_id,
                new_key_version,
                &new_blob_id,
                prev_sha,
                sub,
                false,
                locked_devices.get(sub.signer_device_id.as_str()),
            )
            .await?;
        }

        let revoked_previous_envelopes = sqlx::query(
            "WITH locked AS MATERIALIZED ( \
                 SELECT envelope_id FROM wrapped_key_envelopes \
                 WHERE workspace_id = $1 AND resource_id = $2 AND key_version < $3 AND status = 'active' \
                 ORDER BY envelope_id ASC \
                 FOR UPDATE \
             ) \
             UPDATE wrapped_key_envelopes e \
             SET status = 'revoked', revoked_at = $4 \
             FROM locked \
             WHERE e.envelope_id = locked.envelope_id AND e.status = 'active'",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(ver_i32)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke prior version envelopes", &e))?
        .rows_affected();

        let revoked_previous_workspace_wrapped_deks = sqlx::query(
            "UPDATE workspace_wrapped_deks SET status = 'revoked', revoked_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 AND key_version < $3 AND status = 'active'",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(ver_i32)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke prior version workspace_wrapped_deks", &e))?
        .rows_affected();

        let persisted_dek = pg_insert_workspace_wrapped_dek_tx(&mut tx, &new_wrapped_dek).await?;

        let updated_row =
            if let (Some(prev_sha), Some(sub)) = (verified_prev_sha, blob_commitment.as_ref()) {
                let rev_i64 = blob_commitment_u64_to_pg_i64(sub.revision, "current_revision")?;
                let auth_seq_i64 =
                    blob_commitment_u64_to_pg_i64(sub.authority_seq, "commitment_authority_seq")?;
                let root_gen_i64 = blob_commitment_u64_to_pg_i64(
                    sub.signer_root_generation,
                    "commitment_signer_root_generation",
                )?;
                let roster_seq_i64 = blob_commitment_u64_to_pg_i64(
                    sub.signer_roster_seq,
                    "commitment_signer_roster_seq",
                )?;
                sqlx::query(concat!(
                    "UPDATE opaque_resources \
                 SET current_blob_id = $3, current_key_version = $4, updated_at = $5, \
                     current_blob_sha256 = $6, prev_blob_sha256 = $7, current_revision = $8, \
                     commitment_authority_seq = $9, commitment_signer_user_id = $10, \
                     commitment_signer_root_generation = $11, commitment_signer_roster_seq = $12, \
                     commitment_signer_device_id = $13, commitment_signature_algorithm = $14, \
                     commitment_signature = $15, commitment_pq_signature = $16 \
                 WHERE workspace_id = $1 AND resource_id = $2 \
                 RETURNING ",
                    opaque_resource_select_cols!()
                ))
                .bind(workspace_id.as_str())
                .bind(resource_id.as_str())
                .bind(new_blob_id.as_str())
                .bind(ver_i32)
                .bind(now)
                .bind(sub.blob_sha256.as_slice())
                .bind(prev_sha.as_slice())
                .bind(rev_i64)
                .bind(auth_seq_i64)
                .bind(sub.signer_user_id.as_str())
                .bind(root_gen_i64)
                .bind(roster_seq_i64)
                .bind(sub.signer_device_id.as_str())
                .bind(sub.signature_algorithm.as_str())
                .bind(sub.signature.as_slice())
                .bind(sub.pq_signature.as_deref())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err(
                        "advance opaque_resource key_version and blob commitment",
                        &e,
                    )
                })?
            } else {
                sqlx::query(concat!(
                    "UPDATE opaque_resources \
                 SET current_blob_id = $3, current_key_version = $4, updated_at = $5 \
                 WHERE workspace_id = $1 AND resource_id = $2 \
                 RETURNING ",
                    opaque_resource_select_cols!()
                ))
                .bind(workspace_id.as_str())
                .bind(resource_id.as_str())
                .bind(new_blob_id.as_str())
                .bind(ver_i32)
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("advance opaque_resource key_version", &e))?
            };
        let final_resource = parse_opaque_resource_row(&updated_row)?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit rotate_resource_workspace_wrapped_dek tx", &e))?;

        Ok(KeyRotationResult {
            resource: final_resource,
            revoked_previous_envelopes,
            stored_new_envelopes: 0,
            revoked_previous_workspace_wrapped_deks,
            workspace_wrapped_dek: Some(persisted_dek),
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn commit_resource_blob(
        &self,
        input: CommitResourceBlobInput,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        let is_manifest = is_workspace_manifest_resource_id(input.resource_id.as_str());
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin commit_resource_blob tx", &e))?;

        // Level 1 (manifest only): serialize against workspace authority mutations.
        if is_manifest {
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(workspace_role_lock_key(&input.workspace_id))
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_err("acquire workspace role advisory lock for manifest CAS", &e)
                })?;
        }

        // Level 2 (non-manifest doc when enforcing stale WKEK): lock manifest row FOR SHARE
        // strictly BEFORE locking the target document row FOR UPDATE at Level 3 (`L2 -> L3`).
        let manifest_epoch = if input.enforce_stale_wkek && !is_manifest {
            pg_lock_workspace_manifest_epoch_tx(&mut tx, &input.workspace_id).await?
        } else {
            None
        };

        // Level 2 (manifest) / Level 3 (doc): lock target opaque_resources row FOR UPDATE.
        let res_row = sqlx::query(
            "SELECT current_blob_id, current_key_version, current_blob_sha256, \
                    current_revision, commitment_authority_seq, \
                    wkek_epoch_status, wkek_stale_reason \
             FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock opaque_resources for blob commitment CAS", &e))?
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;

        let old_blob_id_raw: String = res_row
            .try_get("current_blob_id")
            .map_err(|e| map_sqlx_err("read current_blob_id", &e))?;
        let old_blob_id = BlobId::new(old_blob_id_raw).map_err(|e| {
            ServerError::Internal(format!("invalid current_blob_id in database: {e}"))
        })?;
        let old_key_version_i32: i32 = res_row
            .try_get("current_key_version")
            .map_err(|e| map_sqlx_err("read current_key_version", &e))?;
        let old_key_version = pg_i32_to_u32(old_key_version_i32, "current_key_version")?;
        let old_blob_sha256: Option<[u8; 32]> = res_row
            .try_get::<Option<Vec<u8>>, _>("current_blob_sha256")
            .map_err(|e| map_sqlx_err("read current_blob_sha256", &e))?
            .as_deref()
            .map(|b| pg_bytes_to_array::<32>(b, "opaque_resources.current_blob_sha256"))
            .transpose()?;
        let old_revision = pg_i64_to_u64(
            res_row
                .try_get("current_revision")
                .map_err(|e| map_sqlx_err("read current_revision", &e))?,
            "opaque_resources.current_revision",
        )?;
        let old_authority_seq = res_row
            .try_get::<Option<i64>, _>("commitment_authority_seq")
            .map_err(|e| map_sqlx_err("read commitment_authority_seq", &e))?
            .map(|v| pg_i64_to_u64(v, "opaque_resources.commitment_authority_seq"))
            .transpose()?;
        let row_wkek_status_raw: String = res_row
            .try_get("wkek_epoch_status")
            .map_err(|e| map_sqlx_err("read wkek_epoch_status", &e))?;
        let row_wkek_status = WkekEpochStatus::from_db_str(&row_wkek_status_raw)?;
        let row_wkek_stale_reason: Option<String> = res_row
            .try_get("wkek_stale_reason")
            .map_err(|e| map_sqlx_err("read wkek_stale_reason", &e))?;

        if input.expected_blob_id != old_blob_id {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_blob_id `{}` does not match server current_blob_id `{}`",
                    input.expected_blob_id, old_blob_id
                ),
            });
        }
        if input.expected_key_version != old_key_version {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_key_version {} does not match server current_key_version {}",
                    input.expected_key_version, old_key_version
                ),
            });
        }
        if old_blob_sha256.is_some() && input.new_blob_id == input.expected_blob_id {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "new_blob_id must differ from expected_blob_id on committed blob updates"
                    .to_owned(),
            });
        }

        if input.enforce_stale_wkek {
            if is_manifest {
                ensure_wkek_epoch_not_stale(
                    &input.workspace_id,
                    row_wkek_status,
                    row_wkek_stale_reason.as_deref(),
                )?;
            } else if let Some(ref epoch) = manifest_epoch {
                let has_active_team_pool = sqlx::query(
                    "SELECT 1 FROM workspace_wrapped_deks \
                     WHERE workspace_id = $1 AND resource_id = $2 AND key_version = $3 AND status = 'active' \
                     LIMIT 1",
                )
                .bind(input.workspace_id.as_str())
                .bind(input.resource_id.as_str())
                .bind(old_key_version_i32)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check active team-pool workspace_wrapped_dek for commit", &e))?
                .is_some();
                if has_active_team_pool {
                    ensure_wkek_epoch_not_stale(
                        &input.workspace_id,
                        epoch.status,
                        epoch.stale_reason.as_deref(),
                    )?;
                }
            }
        }

        let prev_sha = evaluate_blob_commitment_transition(
            old_blob_sha256,
            old_revision,
            old_authority_seq,
            input.expected_blob_sha256,
            input.expected_revision,
            input.new_revision,
            input.authority_seq,
            true,
        )?;

        // Level 3b: lock signer account FOR SHARE (`user_id ASC`).
        let acct_statuses = pg_lock_accounts_status_for_share_tx(
            &mut tx,
            &[input.signer_user_id.as_str().to_owned()],
            "lock signer account FOR SHARE for commit_resource_blob",
        )
        .await?;

        // Level 4: lock signer device FOR SHARE (`device_id ASC`).
        let locked_devices = pg_lock_devices_for_share_tx(
            &mut tx,
            &[input.signer_device_id.as_str().to_owned()],
            "lock signer device FOR SHARE for commit_resource_blob",
        )
        .await?;

        // Level 5: verify signer account active, writer role (`Editor`/`Admin`/`Owner`, NEVER `Viewer`), roster & `verify_strict`.
        pg_ensure_signer_account_active(&acct_statuses, &input.signer_user_id)?;
        let sub = input.as_submission();
        pg_verify_blob_commitment_tx(
            &mut tx,
            &input.workspace_id,
            &input.resource_id,
            old_key_version,
            &input.new_blob_id,
            prev_sha,
            &sub,
            false,
            locked_devices.get(input.signer_device_id.as_str()),
        )
        .await?;

        // Level 5: atomically swing blob pointer & all 11 commitment columns (never touching wkek_*).
        let rev_i64 = blob_commitment_u64_to_pg_i64(input.new_revision, "new_revision")?;
        let auth_seq_i64 =
            blob_commitment_u64_to_pg_i64(input.authority_seq, "commitment_authority_seq")?;
        let root_gen_i64 = blob_commitment_u64_to_pg_i64(
            input.signer_root_generation,
            "commitment_signer_root_generation",
        )?;
        let roster_seq_i64 =
            blob_commitment_u64_to_pg_i64(input.signer_roster_seq, "commitment_signer_roster_seq")?;

        let updated_row = sqlx::query(concat!(
            "UPDATE opaque_resources \
             SET current_blob_id = $3, updated_at = $4, \
                 current_blob_sha256 = $5, prev_blob_sha256 = $6, current_revision = $7, \
                 commitment_authority_seq = $8, commitment_signer_user_id = $9, \
                 commitment_signer_root_generation = $10, commitment_signer_roster_seq = $11, \
                 commitment_signer_device_id = $12, commitment_signature_algorithm = $13, \
                 commitment_signature = $14, commitment_pq_signature = $15 \
             WHERE workspace_id = $1 AND resource_id = $2 \
             RETURNING ",
            opaque_resource_select_cols!()
        ))
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .bind(input.new_blob_id.as_str())
        .bind(input.now)
        .bind(input.new_blob_sha256.as_slice())
        .bind(prev_sha.as_slice())
        .bind(rev_i64)
        .bind(auth_seq_i64)
        .bind(input.signer_user_id.as_str())
        .bind(root_gen_i64)
        .bind(roster_seq_i64)
        .bind(input.signer_device_id.as_str())
        .bind(input.signature_algorithm.as_str())
        .bind(input.signature.as_slice())
        .bind(input.pq_signature.as_deref())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("commit opaque_resources blob commitment", &e))?;

        let committed = parse_opaque_resource_row(&updated_row)?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit commit_resource_blob tx", &e))?;
        Ok(committed)
    }

    #[allow(clippy::too_many_lines)]
    async fn commit_resource_blob_legacy_unsigned(
        &self,
        input: CommitResourceBlobLegacyCasInput,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        let is_manifest = is_workspace_manifest_resource_id(input.resource_id.as_str());
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin commit_resource_blob_legacy_unsigned tx", &e))?;

        // Level 1: serialize against concurrent genesis WorkspaceAuthorityStatement append.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(workspace_role_lock_key(&input.workspace_id))
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                map_sqlx_err(
                    "acquire workspace advisory lock for legacy unsigned CAS",
                    &e,
                )
            })?;

        // Level 2 (non-manifest doc when enforcing stale WKEK): lock manifest row FOR SHARE
        // strictly BEFORE locking the target document row FOR UPDATE at Level 3 (`L1 -> L2 -> L3`).
        let manifest_epoch = if input.enforce_stale_wkek && !is_manifest {
            pg_lock_workspace_manifest_epoch_tx(&mut tx, &input.workspace_id).await?
        } else {
            None
        };

        // Level 2 (manifest) / Level 3 (doc): lock target opaque_resources row FOR UPDATE.
        let res_row = sqlx::query(
            "SELECT current_blob_id, current_key_version, current_blob_sha256, \
                    wkek_epoch_status, wkek_stale_reason \
             FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock opaque_resources for legacy unsigned CAS", &e))?
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;

        // Condition 3: workspace must have ZERO WorkspaceAuthorityStatement rows.
        let has_authority: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM workspace_authority_statements WHERE workspace_id = $1)",
        )
        .bind(input.workspace_id.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("check workspace authority statements for legacy CAS", &e))?;
        if has_authority {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "workspace has signed authority statements; signed BlobFreshnessCommitment is required".to_owned(),
            });
        }

        let old_blob_id_raw: String = res_row
            .try_get("current_blob_id")
            .map_err(|e| map_sqlx_err("read current_blob_id", &e))?;
        let old_blob_id = BlobId::new(old_blob_id_raw).map_err(|e| {
            ServerError::Internal(format!("invalid current_blob_id in database: {e}"))
        })?;
        let old_key_version_i32: i32 = res_row
            .try_get("current_key_version")
            .map_err(|e| map_sqlx_err("read current_key_version", &e))?;
        let old_key_version = pg_i32_to_u32(old_key_version_i32, "current_key_version")?;
        let old_blob_sha256: Option<Vec<u8>> = res_row
            .try_get("current_blob_sha256")
            .map_err(|e| map_sqlx_err("read current_blob_sha256", &e))?;
        let row_wkek_status_raw: String = res_row
            .try_get("wkek_epoch_status")
            .map_err(|e| map_sqlx_err("read wkek_epoch_status", &e))?;
        let row_wkek_status = WkekEpochStatus::from_db_str(&row_wkek_status_raw)?;
        let row_wkek_stale_reason: Option<String> = res_row
            .try_get("wkek_stale_reason")
            .map_err(|e| map_sqlx_err("read wkek_stale_reason", &e))?;

        // Condition 4: one-way ratchet — once committed, unsigned CAS is permanently disallowed.
        if old_blob_sha256.is_some() {
            return Err(ServerError::Conflict {
                code: "BLOB_COMMITMENT_REQUIRED",
                message: "resource already has a signed BlobFreshnessCommitment; unsigned CAS is not permitted".to_owned(),
            });
        }

        if input.expected_blob_id != old_blob_id {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_blob_id `{}` does not match server current_blob_id `{}`",
                    input.expected_blob_id, old_blob_id
                ),
            });
        }
        if input.expected_key_version != old_key_version {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_key_version {} does not match server current_key_version {}",
                    input.expected_key_version, old_key_version
                ),
            });
        }
        if input.new_blob_id == input.expected_blob_id {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "new_blob_id must differ from expected_blob_id on blob CAS updates"
                    .to_owned(),
            });
        }

        if input.enforce_stale_wkek {
            if is_manifest {
                ensure_wkek_epoch_not_stale(
                    &input.workspace_id,
                    row_wkek_status,
                    row_wkek_stale_reason.as_deref(),
                )?;
            } else if let Some(ref epoch) = manifest_epoch {
                let has_active_team_pool = sqlx::query(
                    "SELECT 1 FROM workspace_wrapped_deks \
                     WHERE workspace_id = $1 AND resource_id = $2 AND key_version = $3 AND status = 'active' \
                     LIMIT 1",
                )
                .bind(input.workspace_id.as_str())
                .bind(input.resource_id.as_str())
                .bind(old_key_version_i32)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("check active team-pool workspace_wrapped_dek for legacy CAS", &e))?
                .is_some();
                if has_active_team_pool {
                    ensure_wkek_epoch_not_stale(
                        &input.workspace_id,
                        epoch.status,
                        epoch.stale_reason.as_deref(),
                    )?;
                }
            }
        }

        let updated_row = sqlx::query(concat!(
            "UPDATE opaque_resources \
             SET current_blob_id = $3, updated_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 \
             RETURNING ",
            opaque_resource_select_cols!()
        ))
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .bind(input.new_blob_id.as_str())
        .bind(input.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("update opaque_resources via legacy unsigned CAS", &e))?;

        let updated = parse_opaque_resource_row(&updated_row)?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit commit_resource_blob_legacy_unsigned tx", &e))?;
        Ok(updated)
    }

    async fn acquire_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        holder_user_id: &UserId,
        holder_device_id: &DeviceId,
        holder_session_id: Uuid,
        ttl_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AcquireEditLeaseResult, ServerError> {
        ensure_non_manifest_edit_lease_resource(resource_id)?;
        let ttl_i64 = validate_edit_lease_ttl(ttl_secs)?;
        let now = truncate_to_micros(now);
        let expires_at = truncate_to_micros(now + TimeDelta::seconds(ttl_i64));

        // Out-of-transaction opportunistic pruning (`FOR UPDATE SKIP LOCKED`, max 500 rows).
        self.maybe_prune_expired_edit_leases(now).await;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin acquire_edit_lease tx", &err))?;

        // Strict ADR-005 order: L1 -> L3 -> L3b -> L4 -> L5a before L5b upsert.
        pg_lock_and_verify_edit_lease_auth_tx(
            &mut tx,
            &EditLeaseAuthCheck {
                workspace_id,
                resource_id,
                user_id: holder_user_id,
                device_id: holder_device_id,
                session_id: holder_session_id,
                require_ws_manage: false,
                step_up_assertion_id: None,
                now,
            },
        )
        .await?;

        // ADR-005 Level 5b: Atomic acquire / self-renew / expired-takeover upsert.
        let fresh_token = generate_opaque_token();
        for _attempt in 0..4 {
            let acquired_row = sqlx::query(
                "INSERT INTO document_edit_leases \
                     (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (workspace_id, resource_id) DO UPDATE \
                     SET holder_user_id = EXCLUDED.holder_user_id, \
                         holder_device_id = EXCLUDED.holder_device_id, \
                         lease_token = CASE \
                             WHEN document_edit_leases.expires_at > $6 \
                              AND document_edit_leases.holder_user_id = $3 \
                              AND document_edit_leases.holder_device_id = $4 \
                             THEN document_edit_leases.lease_token \
                             ELSE EXCLUDED.lease_token \
                         END, \
                         acquired_at = CASE \
                             WHEN document_edit_leases.expires_at > $6 \
                              AND document_edit_leases.holder_user_id = $3 \
                              AND document_edit_leases.holder_device_id = $4 \
                              AND document_edit_leases.acquired_at < EXCLUDED.expires_at \
                             THEN document_edit_leases.acquired_at \
                             ELSE EXCLUDED.acquired_at \
                         END, \
                         expires_at = EXCLUDED.expires_at \
                     WHERE document_edit_leases.expires_at <= $6 \
                        OR (document_edit_leases.holder_user_id = $3 \
                            AND document_edit_leases.holder_device_id = $4) \
                 RETURNING workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at",
            )
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .bind(holder_user_id.as_str())
            .bind(holder_device_id.as_str())
            .bind(fresh_token.expose_secret())
            .bind(now)
            .bind(expires_at)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("upsert document_edit_leases", &err))?;

            if let Some(row) = acquired_row {
                let view = parse_edit_lease_view_row(&row)?;
                let raw_token: String = row
                    .try_get("lease_token")
                    .map_err(|err| map_sqlx_err("read document_edit_leases.lease_token", &err))?;
                tx.commit()
                    .await
                    .map_err(|err| map_sqlx_err("commit acquire_edit_lease tx", &err))?;
                return Ok(AcquireEditLeaseResult {
                    acquired: true,
                    workspace_id: view.workspace_id,
                    resource_id: view.resource_id,
                    holder_user_id: view.holder_user_id,
                    holder_device_id: view.holder_device_id,
                    lease_token: Some(SecretString::new(raw_token)),
                    acquired_at: view.acquired_at,
                    expires_at: view.expires_at,
                });
            }

            // Held by another active `(holder_user_id, holder_device_id)`: inspect WITHOUT
            // selecting `lease_token`.
            let holder_row = sqlx::query(
                "SELECT workspace_id, resource_id, holder_user_id, holder_device_id, acquired_at, expires_at \
                 FROM document_edit_leases \
                 WHERE workspace_id = $1 AND resource_id = $2",
            )
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("inspect conflicting document_edit_leases row", &err))?;

            if let Some(row) = holder_row {
                let view = parse_edit_lease_view_row(&row)?;
                if view.expires_at > now
                    && (view.holder_user_id != *holder_user_id
                        || view.holder_device_id != *holder_device_id)
                {
                    tx.commit().await.map_err(|err| {
                        map_sqlx_err("commit conflicting acquire_edit_lease tx", &err)
                    })?;
                    return Ok(AcquireEditLeaseResult {
                        acquired: false,
                        workspace_id: view.workspace_id,
                        resource_id: view.resource_id,
                        holder_user_id: view.holder_user_id,
                        holder_device_id: view.holder_device_id,
                        lease_token: None,
                        acquired_at: view.acquired_at,
                        expires_at: view.expires_at,
                    });
                }
            }
        }

        Err(ServerError::Conflict {
            code: "EDIT_LEASE_CONTENTION",
            message: "concurrent edit lease contention; please retry".to_owned(),
        })
    }

    async fn release_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        caller_user_id: &UserId,
        caller_device_id: &DeviceId,
        caller_session_id: Uuid,
        force: bool,
        step_up_assertion_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<ReleaseEditLeaseResult, ServerError> {
        ensure_non_manifest_edit_lease_resource(resource_id)?;
        if force && step_up_assertion_id.is_none() {
            return Err(ServerError::TotpStepUpInvalid);
        }
        let now = truncate_to_micros(now);
        self.maybe_prune_expired_edit_leases(now).await;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin release_edit_lease tx", &err))?;

        // Strict ADR-005 order: L1 -> L3 -> L3b -> L4 -> L5a -> [L5a'] before L5b delete.
        pg_lock_and_verify_edit_lease_auth_tx(
            &mut tx,
            &EditLeaseAuthCheck {
                workspace_id,
                resource_id,
                user_id: caller_user_id,
                device_id: caller_device_id,
                session_id: caller_session_id,
                require_ws_manage: force,
                step_up_assertion_id,
                now,
            },
        )
        .await?;

        // ADR-005 Level 5b: Lock single PK row FOR UPDATE.
        let existing_row = sqlx::query(
            "SELECT holder_user_id, holder_device_id, expires_at \
             FROM document_edit_leases \
             WHERE workspace_id = $1 AND resource_id = $2 \
             FOR UPDATE",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock document_edit_leases for release", &err))?;

        let Some(row) = existing_row else {
            tx.commit()
                .await
                .map_err(|err| map_sqlx_err("commit empty release_edit_lease tx", &err))?;
            return Ok(ReleaseEditLeaseResult {
                released: false,
                previous_holder_user_id: None,
                previous_holder_device_id: None,
            });
        };

        let raw_holder_user: String = row
            .try_get("holder_user_id")
            .map_err(|err| map_sqlx_err("read release holder_user_id", &err))?;
        let raw_holder_device: String = row
            .try_get("holder_device_id")
            .map_err(|err| map_sqlx_err("read release holder_device_id", &err))?;
        let expires_at: DateTime<Utc> = row
            .try_get("expires_at")
            .map_err(|err| map_sqlx_err("read release expires_at", &err))?;
        let holder_user_id = UserId::new(raw_holder_user)?;
        let holder_device_id = DeviceId::new(raw_holder_device)?;

        if truncate_to_micros(expires_at) <= now {
            sqlx::query(
                "DELETE FROM document_edit_leases \
                 WHERE workspace_id = $1 AND resource_id = $2",
            )
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("cleanup expired document_edit_leases row", &err))?;
            tx.commit()
                .await
                .map_err(|err| map_sqlx_err("commit expired release_edit_lease tx", &err))?;
            return Ok(ReleaseEditLeaseResult {
                released: false,
                previous_holder_user_id: None,
                previous_holder_device_id: None,
            });
        }

        if force || (holder_user_id == *caller_user_id && holder_device_id == *caller_device_id) {
            sqlx::query(
                "DELETE FROM document_edit_leases \
                 WHERE workspace_id = $1 AND resource_id = $2",
            )
            .bind(workspace_id.as_str())
            .bind(resource_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("delete document_edit_leases row", &err))?;
            tx.commit()
                .await
                .map_err(|err| map_sqlx_err("commit release_edit_lease tx", &err))?;
            return Ok(ReleaseEditLeaseResult {
                released: true,
                previous_holder_user_id: Some(holder_user_id),
                previous_holder_device_id: Some(holder_device_id),
            });
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit noop release_edit_lease tx", &err))?;
        Ok(ReleaseEditLeaseResult {
            released: false,
            previous_holder_user_id: None,
            previous_holder_device_id: None,
        })
    }

    async fn get_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        now: DateTime<Utc>,
    ) -> Result<Option<EditLeaseView>, ServerError> {
        ensure_non_manifest_edit_lease_resource(resource_id)?;
        let now = truncate_to_micros(now);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin get_edit_lease tx", &err))?;

        // ADR-005 Level 3: Lock target non-manifest opaque_resource FOR SHARE.
        let resource_exists = sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 \
             FOR SHARE",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock opaque_resources for get_edit_lease", &err))?;
        if resource_exists.is_none() {
            return Err(ServerError::NotFound(
                "opaque resource not found".to_owned(),
            ));
        }

        // ADR-005 Level 5: Read active non-expired lease WITHOUT selecting `lease_token`.
        let row = sqlx::query(
            "SELECT workspace_id, resource_id, holder_user_id, holder_device_id, acquired_at, expires_at \
             FROM document_edit_leases \
             WHERE workspace_id = $1 \
               AND resource_id = $2 \
               AND expires_at > $3",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("get document_edit_leases row", &err))?;

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit get_edit_lease tx", &err))?;
        row.as_ref().map(parse_edit_lease_view_row).transpose()
    }

    async fn list_workspace_edit_leases(
        &self,
        workspace_id: &WorkspaceId,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<WorkspaceEditLeaseList, ServerError> {
        let limit = validate_edit_lease_list_limit(limit)?;
        let now = truncate_to_micros(now);
        self.maybe_prune_expired_edit_leases(now).await;

        let fetch_limit = i64::from(limit) + 1;
        let rows = sqlx::query(
            "SELECT workspace_id, resource_id, holder_user_id, holder_device_id, acquired_at, expires_at \
             FROM document_edit_leases \
             WHERE workspace_id = $1 \
               AND expires_at > $2 \
             ORDER BY resource_id ASC \
             LIMIT $3",
        )
        .bind(workspace_id.as_str())
        .bind(now)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("list workspace document_edit_leases", &err))?;

        let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
        let truncated = rows.len() > limit_usize;
        let leases = rows
            .iter()
            .take(limit_usize)
            .map(parse_edit_lease_view_row)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(WorkspaceEditLeaseList { leases, truncated })
    }
}

#[async_trait]
#[allow(clippy::too_many_lines)]
impl AuditStore for PostgresAuditStore {
    async fn append_audit_event(&self, event: NewAuditEvent) -> Result<AuditLogEntry, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin append_audit_event tx", &e))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(AUDIT_LOG_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire audit log advisory lock", &e))?;

        let last_row =
            sqlx::query("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("fetch audit chain head", &e))?;

        let (next_seq, prev_hash) = if let Some(row) = last_row {
            let last_seq: i64 = row
                .try_get("seq")
                .map_err(|e| map_sqlx_err("read audit head seq", &e))?;
            let last_hash_vec: Vec<u8> = row
                .try_get("entry_hash")
                .map_err(|e| map_sqlx_err("read audit head entry_hash", &e))?;
            (last_seq + 1, bytes_to_array(&last_hash_vec, "entry_hash")?)
        } else {
            (1_i64, GENESIS_AUDIT_HASH)
        };

        let entry = AuditLogEntry::from_event(next_seq, prev_hash, event);
        let meta_str = serde_json::to_string(&entry.metadata_json)
            .map_err(|e| ServerError::Internal(format!("serialize audit metadata_json: {e}")))?;

        sqlx::query(
            "INSERT INTO audit_log \
             (seq, event_id, occurred_at, actor_user_id, actor_device_id, workspace_id, \
              resource_id, action, decision, reason_code, metadata_json, prev_hash, entry_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, $13)",
        )
        .bind(entry.seq)
        .bind(entry.event_id)
        .bind(entry.occurred_at)
        .bind(&entry.actor_user_id)
        .bind(entry.actor_device_id.as_deref())
        .bind(entry.workspace_id.as_deref())
        .bind(entry.resource_id.as_deref())
        .bind(&entry.action)
        .bind(&entry.decision)
        .bind(&entry.reason_code)
        .bind(&meta_str)
        .bind(entry.prev_hash.as_slice())
        .bind(entry.entry_hash.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("insert audit_log entry", &e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit append_audit_event tx", &e))?;

        Ok(entry)
    }

    async fn list_audit_entries(
        &self,
        workspace_id: Option<&WorkspaceId>,
    ) -> Result<Vec<AuditLogEntry>, ServerError> {
        let rows = sqlx::query(
            "SELECT seq, event_id, occurred_at, actor_user_id, actor_device_id, workspace_id, \
                    resource_id, action, decision, reason_code, \
                    metadata_json::text AS metadata_json, prev_hash, entry_hash \
             FROM audit_log \
             WHERE $1::text IS NULL OR workspace_id = $1 \
             ORDER BY seq ASC",
        )
        .bind(workspace_id.map(WorkspaceId::as_str))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_audit_entries", &e))?;

        rows.iter().map(parse_audit_log_row).collect()
    }

    async fn verify_chain(&self) -> Result<u64, ServerError> {
        let entries = self.list_audit_entries(None).await?;
        verify_audit_chain(&entries).map_err(|violation| {
            ServerError::Internal(format!("audit chain violation: {violation}"))
        })?;
        Ok(u64::try_from(entries.len()).unwrap_or(u64::MAX))
    }

    async fn persist_audit_checkpoint_if_needed(
        &self,
        signer: &AuditCheckpointSigner,
        captured_at: DateTime<Utc>,
        interval_events: u64,
        interval_secs: u64,
        force: bool,
    ) -> Result<Option<AuditCheckpointRecord>, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin persist_audit_checkpoint tx", &e))?;

        // Phase A: acquire AUDIT_LOG_ADVISORY_LOCK_KEY; ZERO external I/O inside this transaction!
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(AUDIT_LOG_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("acquire audit log advisory lock for checkpoint", &e))?;

        let head_row =
            sqlx::query("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("fetch audit_log head for checkpoint", &e))?;

        let Some(head_row) = head_row else {
            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit empty checkpoint no-op tx", &e))?;
            return Ok(None);
        };

        let head_seq: i64 = head_row
            .try_get("seq")
            .map_err(|e| map_sqlx_err("read audit_log.seq for checkpoint", &e))?;
        let head_hash_vec: Vec<u8> = head_row
            .try_get("entry_hash")
            .map_err(|e| map_sqlx_err("read audit_log.entry_hash for checkpoint", &e))?;
        let head_entry_hash: [u8; 32] = bytes_to_array(&head_hash_vec, "entry_hash")?;

        let last_cp_row = sqlx::query(
            "SELECT checkpoint_id, head_seq, checkpoint_hash, captured_at \
             FROM audit_log_checkpoints \
             ORDER BY checkpoint_id DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("fetch latest audit checkpoint", &e))?;

        let now = truncate_to_micros(captured_at);
        let (last_summary, next_id, prev_checkpoint_hash) = if let Some(row) = last_cp_row {
            let last_id_raw: i64 = row
                .try_get("checkpoint_id")
                .map_err(|e| map_sqlx_err("read latest checkpoint_id", &e))?;
            let last_id = pg_i64_to_u64(last_id_raw, "audit_log_checkpoints.checkpoint_id")?;
            let last_head_seq: i64 = row
                .try_get("head_seq")
                .map_err(|e| map_sqlx_err("read latest checkpoint head_seq", &e))?;
            let last_hash_vec: Vec<u8> = row
                .try_get("checkpoint_hash")
                .map_err(|e| map_sqlx_err("read latest checkpoint_hash", &e))?;
            let last_captured_at: DateTime<Utc> = row
                .try_get("captured_at")
                .map_err(|e| map_sqlx_err("read latest checkpoint captured_at", &e))?;
            let next_id = last_id
                .checked_add(1)
                .ok_or_else(|| ServerError::Internal("audit checkpoint_id overflow".to_owned()))?;
            (
                Some((last_head_seq, truncate_to_micros(last_captured_at))),
                next_id,
                bytes_to_array(&last_hash_vec, "checkpoint_hash")?,
            )
        } else {
            (None, 1_u64, [0u8; 32])
        };

        let first_occurred_at = if last_summary.is_none() && !force {
            sqlx::query("SELECT occurred_at FROM audit_log ORDER BY seq ASC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("fetch earliest audit_log occurred_at", &e))?
                .map(|r| {
                    r.try_get::<DateTime<Utc>, _>("occurred_at")
                        .map(truncate_to_micros)
                        .map_err(|e| map_sqlx_err("read earliest audit_log.occurred_at", &e))
                })
                .transpose()?
        } else {
            None
        };

        if !should_trigger_checkpoint(
            head_seq,
            first_occurred_at,
            last_summary,
            now,
            interval_events,
            interval_secs,
            force,
        ) {
            tx.commit()
                .await
                .map_err(|e| map_sqlx_err("commit idle checkpoint no-op tx", &e))?;
            return Ok(None);
        }

        let record = signer.sign_checkpoint(
            next_id,
            head_seq,
            head_entry_hash,
            prev_checkpoint_hash,
            now,
        )?;
        let pg_checkpoint_id = u64_to_pg_i64(record.checkpoint_id, "checkpoint_id")?;

        sqlx::query(
            "INSERT INTO audit_log_checkpoints \
             (checkpoint_id, head_seq, head_entry_hash, prev_checkpoint_hash, checkpoint_hash, \
              signer_key_id, signature_algorithm, signature, pq_signature, \
              external_anchor_uri, external_anchor_receipt, captured_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, NULL, $10)",
        )
        .bind(pg_checkpoint_id)
        .bind(record.head_seq)
        .bind(record.head_entry_hash.as_slice())
        .bind(record.prev_checkpoint_hash.as_slice())
        .bind(record.checkpoint_hash.as_slice())
        .bind(&record.signer_key_id)
        .bind(record.signature_algorithm.as_str())
        .bind(record.signature.as_slice())
        .bind(record.pq_signature.as_deref())
        .bind(record.captured_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("insert audit_log_checkpoints row", &e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit persist_audit_checkpoint tx", &e))?;

        Ok(Some(record))
    }

    async fn list_unanchored_checkpoints(
        &self,
        limit: usize,
    ) -> Result<Vec<AuditCheckpointRecord>, ServerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let pg_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let query = format!(
            "SELECT {AUDIT_CHECKPOINT_SELECT_COLUMNS} \
             FROM audit_log_checkpoints \
             WHERE external_anchor_uri IS NULL \
             ORDER BY checkpoint_id ASC \
             LIMIT $1"
        );
        let rows = sqlx::query(&query)
            .bind(pg_limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_err("list_unanchored_checkpoints", &e))?;

        rows.iter().map(parse_audit_checkpoint_row).collect()
    }

    async fn oldest_unanchored_checkpoint_captured_at(
        &self,
    ) -> Result<Option<DateTime<Utc>>, ServerError> {
        let row = sqlx::query(
            "SELECT MIN(captured_at) AS oldest \
             FROM audit_log_checkpoints \
             WHERE external_anchor_uri IS NULL",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("oldest_unanchored_checkpoint_captured_at", &e))?;

        let oldest: Option<DateTime<Utc>> = row
            .try_get("oldest")
            .map_err(|e| map_sqlx_err("read oldest unanchored captured_at", &e))?;
        Ok(oldest.map(truncate_to_micros))
    }

    async fn mark_checkpoint_anchored(
        &self,
        checkpoint_id: u64,
        external_anchor_uri: &str,
        external_anchor_receipt: &str,
    ) -> Result<bool, ServerError> {
        let pg_id = u64_to_pg_i64(checkpoint_id, "checkpoint_id")?;
        let res = sqlx::query(
            "UPDATE audit_log_checkpoints \
             SET external_anchor_uri = $2, external_anchor_receipt = $3 \
             WHERE checkpoint_id = $1 AND external_anchor_uri IS NULL",
        )
        .bind(pg_id)
        .bind(external_anchor_uri)
        .bind(external_anchor_receipt)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("mark_checkpoint_anchored", &e))?;

        Ok(res.rows_affected() > 0)
    }

    #[allow(clippy::too_many_lines)]
    async fn read_audit_checkpoint_snapshot(
        &self,
        since_seq: Option<i64>,
        anchor_checkpoint_id: Option<u64>,
        since_checkpoint_id: Option<u64>,
        entries_limit: u32,
        checkpoints_limit: u32,
    ) -> Result<AuditCheckpointSnapshot, ServerError> {
        if entries_limit == 0 || entries_limit > MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT {
            return Err(ServerError::BadRequest {
                code: "INVALID_QUERY_PARAM",
                message: format!("limit must be within 1..={MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT}"),
            });
        }
        if checkpoints_limit == 0 || checkpoints_limit > MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT {
            return Err(ServerError::BadRequest {
                code: "INVALID_QUERY_PARAM",
                message: format!(
                    "checkpoints_limit must be within 1..={MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT}"
                ),
            });
        }
        let cp_cap = usize::try_from(checkpoints_limit).unwrap_or(usize::MAX);
        let cp_fetch_limit = i64::from(checkpoints_limit).saturating_add(1);
        let entry_cap = usize::try_from(entries_limit).unwrap_or(usize::MAX);
        let entry_fetch_limit = i64::from(entries_limit).saturating_add(1);

        let mut tx = self
            .pool
            .begin_with("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(|e| map_sqlx_err("begin audit checkpoint REPEATABLE READ snapshot tx", &e))?;

        let head_seq: i64 = sqlx::query("SELECT COALESCE(MAX(seq), 0) AS head_seq FROM audit_log")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("read audit_log head_seq in snapshot", &e))?
            .try_get("head_seq")
            .map_err(|e| map_sqlx_err("extract audit_log head_seq", &e))?;

        let latest_query = format!(
            "SELECT {AUDIT_CHECKPOINT_SELECT_COLUMNS} \
             FROM audit_log_checkpoints \
             ORDER BY checkpoint_id DESC LIMIT 1"
        );
        let latest_checkpoint = sqlx::query(&latest_query)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("read latest audit checkpoint in snapshot", &e))?
            .as_ref()
            .map(parse_audit_checkpoint_row)
            .transpose()?;

        let anchor_checkpoint = if let Some(anchor_id) = anchor_checkpoint_id {
            let pg_anchor_id = u64_to_pg_i64(anchor_id, "anchor_checkpoint_id")?;
            let anchor_query = format!(
                "SELECT {AUDIT_CHECKPOINT_SELECT_COLUMNS} \
                 FROM audit_log_checkpoints \
                 WHERE checkpoint_id = $1"
            );
            sqlx::query(&anchor_query)
                .bind(pg_anchor_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("read anchor audit checkpoint in snapshot", &e))?
                .as_ref()
                .map(parse_audit_checkpoint_row)
                .transpose()?
        } else {
            None
        };

        let mut anchor_head_entry_hash = if let Some(ref ac) = anchor_checkpoint {
            sqlx::query("SELECT entry_hash FROM audit_log WHERE seq = $1")
                .bind(ac.head_seq)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("read anchor head entry_hash in snapshot", &e))?
                .map(|row| {
                    let vec: Vec<u8> = row
                        .try_get("entry_hash")
                        .map_err(|e| map_sqlx_err("extract anchor head entry_hash", &e))?;
                    bytes_to_array(&vec, "entry_hash")
                })
                .transpose()?
        } else {
            None
        };

        let mut checkpoints = if let Some(min_cp_id) = since_checkpoint_id.or(anchor_checkpoint_id)
        {
            let pg_min_id = u64_to_pg_i64(min_cp_id, "since_checkpoint_id")?;
            let cp_query = format!(
                "SELECT {AUDIT_CHECKPOINT_SELECT_COLUMNS} \
                 FROM audit_log_checkpoints \
                 WHERE checkpoint_id >= $1 \
                 ORDER BY checkpoint_id ASC \
                 LIMIT $2"
            );
            let rows = sqlx::query(&cp_query)
                .bind(pg_min_id)
                .bind(cp_fetch_limit)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("read audit checkpoints slice in snapshot", &e))?;
            rows.iter()
                .map(parse_audit_checkpoint_row)
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let cp_query = format!(
                "SELECT {AUDIT_CHECKPOINT_SELECT_COLUMNS} \
                 FROM audit_log_checkpoints \
                 ORDER BY checkpoint_id ASC \
                 LIMIT $1"
            );
            let rows = sqlx::query(&cp_query)
                .bind(cp_fetch_limit)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("read all audit checkpoints in snapshot", &e))?;
            rows.iter()
                .map(parse_audit_checkpoint_row)
                .collect::<Result<Vec<_>, _>>()?
        };
        let has_more_checkpoints = checkpoints.len() > cp_cap;
        if has_more_checkpoints {
            checkpoints.truncate(cp_cap);
        }

        let effective_since_seq = since_seq.unwrap_or(0).max(0);
        let segment_rows = sqlx::query(
            "SELECT seq, event_id, occurred_at, actor_user_id, actor_device_id, workspace_id, \
                    resource_id, action, decision, reason_code, \
                    metadata_json::text AS metadata_json, prev_hash, entry_hash \
             FROM audit_log \
             WHERE seq > $1 \
             ORDER BY seq ASC \
             LIMIT $2",
        )
        .bind(effective_since_seq)
        .bind(entry_fetch_limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("read audit_log segment in snapshot", &e))?;
        let mut chain_entries_segment = segment_rows
            .iter()
            .map(parse_audit_log_row)
            .collect::<Result<Vec<_>, _>>()?;
        let has_more_entries = chain_entries_segment.len() > entry_cap;
        if has_more_entries {
            chain_entries_segment.truncate(entry_cap);
        }

        let segment_boundary_prev_hash =
            if effective_since_seq > 0 && effective_since_seq <= head_seq {
                sqlx::query("SELECT entry_hash FROM audit_log WHERE seq = $1")
                    .bind(effective_since_seq)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| map_sqlx_err("read segment boundary entry_hash in snapshot", &e))?
                    .map(|row| {
                        let vec: Vec<u8> = row
                            .try_get("entry_hash")
                            .map_err(|e| map_sqlx_err("extract segment boundary entry_hash", &e))?;
                        bytes_to_array(&vec, "entry_hash")
                    })
                    .transpose()?
            } else {
                None
            };
        if anchor_head_entry_hash.is_none() && anchor_checkpoint_id.is_none() {
            anchor_head_entry_hash = segment_boundary_prev_hash;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit audit checkpoint REPEATABLE READ snapshot tx", &e))?;

        Ok(AuditCheckpointSnapshot {
            head_seq,
            latest_checkpoint,
            anchor_checkpoint,
            anchor_head_entry_hash,
            checkpoints,
            chain_entries_segment,
            has_more_entries,
            has_more_checkpoints,
            segment_boundary_prev_hash,
        })
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL Ephemeral Exchange Session Store (Multi-Replica Safe)
// ---------------------------------------------------------------------------

/// Production PostgreSQL [`ExchangeSessionStore`] storing SHA-256 hashed
/// anti-replay nonces with atomic row-locked single-use consumption and a
/// bounded admission cap across horizontally scaled replicas.
#[derive(Debug, Clone)]
pub struct PostgresExchangeSessionStore {
    pool: PgPool,
    max_sessions: usize,
    max_sessions_per_user: usize,
}

impl PostgresExchangeSessionStore {
    /// Creates a PostgreSQL-backed [`ExchangeSessionStore`] over an existing pool
    /// enforcing the default hard capacity (`MAX_CACHED_EXCHANGE_SESSIONS`) and
    /// per-user cap (`DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER`).
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self::with_limits(
            pool,
            MAX_CACHED_EXCHANGE_SESSIONS,
            DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER,
        )
    }

    /// Creates a PostgreSQL-backed [`ExchangeSessionStore`] enforcing an explicit
    /// hard maximum number of tracked sessions (clamped to at least 1).
    #[must_use]
    pub const fn with_max_sessions(pool: PgPool, max_sessions: usize) -> Self {
        Self::with_limits(pool, max_sessions, DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER)
    }

    /// Creates a PostgreSQL-backed [`ExchangeSessionStore`] enforcing explicit
    /// global and per-user active session ceilings (each clamped to at least 1,
    /// and per-user clamped to `<= max_sessions`).
    #[must_use]
    pub const fn with_limits(
        pool: PgPool,
        max_sessions: usize,
        max_sessions_per_user: usize,
    ) -> Self {
        let clamped_global = if max_sessions == 0 { 1 } else { max_sessions };
        let clamped_per_user = if max_sessions_per_user == 0 {
            1
        } else if max_sessions_per_user > clamped_global {
            clamped_global
        } else {
            max_sessions_per_user
        };
        Self {
            pool,
            max_sessions: clamped_global,
            max_sessions_per_user: clamped_per_user,
        }
    }

    /// Returns the configured hard capacity ceiling for tracked exchange sessions.
    #[must_use]
    pub const fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    /// Returns the configured per-user active exchange session cap.
    #[must_use]
    pub const fn max_sessions_per_user(&self) -> usize {
        self.max_sessions_per_user
    }
}

#[async_trait]
impl ExchangeSessionStore for PostgresExchangeSessionStore {
    #[allow(clippy::too_many_lines)]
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
        let issued_at = truncate_to_micros(now);
        let expires_at = truncate_to_micros(issued_at + TimeDelta::seconds(ttl_secs.max(1)));
        let exchange_session_id = Uuid::new_v4();
        let retrieval_nonce = generate_opaque_token().expose_secret().to_owned();
        let nonce_hash = hash_token(&retrieval_nonce);
        let max_sessions_i64 = i64::try_from(self.max_sessions).unwrap_or(i64::MAX);
        let max_per_user_i64 = i64::try_from(self.max_sessions_per_user).unwrap_or(i64::MAX);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin create exchange session tx", &err))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(EXCHANGE_SESSION_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("acquire exchange session advisory lock", &err))?;

        // Step 1: Prune expired rows to keep the table bounded.
        sqlx::query("DELETE FROM ephemeral_exchange_sessions WHERE expires_at <= $1")
            .bind(issued_at)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("prune expired ephemeral exchange sessions", &err))?;

        // Step 2: Enforce per-user active (unconsumed, unexpired) session cap BEFORE
        // touching global capacity or reclaiming any other tenant's consumed nonces.
        let user_active_row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS cnt \
             FROM ephemeral_exchange_sessions \
             WHERE user_id = $1 AND consumed_at IS NULL AND expires_at > $2",
        )
        .bind(user_id.as_str())
        .bind(issued_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("count user active ephemeral exchange sessions", &err))?;
        let user_active_count: i64 = user_active_row.try_get("cnt").map_err(|err| {
            map_sqlx_err("read user active ephemeral exchange session count", &err)
        })?;
        if user_active_count >= max_per_user_i64 {
            tx.commit()
                .await
                .map_err(|err| map_sqlx_err("commit exchange session cleanup tx", &err))?;
            return Err(ServerError::TooManyRequests {
                code: "EXCHANGE_SESSION_CAPACITY_EXCEEDED",
                message: "too many active key-exchange sessions for this user; retry shortly"
                    .to_owned(),
                retry_after_secs: 5,
            });
        }

        // Step 3: Bound per-user consumed rows (evicting only THIS user's oldest
        // consumed nonces beyond `max_sessions_per_user`) so a single user looping
        // create+consume cannot fill global capacity and flush other tenants' nonces.
        sqlx::query(
            "DELETE FROM ephemeral_exchange_sessions \
             WHERE exchange_session_id IN ( \
                 SELECT exchange_session_id \
                 FROM ephemeral_exchange_sessions \
                 WHERE user_id = $1 AND consumed_at IS NOT NULL \
                 ORDER BY consumed_at DESC, issued_at DESC \
                 OFFSET $2 \
             )",
        )
        .bind(user_id.as_str())
        .bind(max_per_user_i64)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("prune user consumed ephemeral exchange sessions", &err))?;

        // Step 4: Check global table count; reclaim only caller's consumed rows first,
        // then only the oldest global consumed rows needed to open a single slot.
        let total_row =
            sqlx::query("SELECT COUNT(*)::BIGINT AS cnt FROM ephemeral_exchange_sessions")
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| map_sqlx_err("count ephemeral exchange sessions", &err))?;
        let mut total_count: i64 = total_row
            .try_get("cnt")
            .map_err(|err| map_sqlx_err("read ephemeral exchange session count", &err))?;

        if total_count >= max_sessions_i64 {
            sqlx::query(
                "DELETE FROM ephemeral_exchange_sessions \
                 WHERE user_id = $1 AND consumed_at IS NOT NULL",
            )
            .bind(user_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                map_sqlx_err("reclaim caller consumed ephemeral exchange sessions", &err)
            })?;

            total_count =
                sqlx::query("SELECT COUNT(*)::BIGINT AS cnt FROM ephemeral_exchange_sessions")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|err| map_sqlx_err("recount ephemeral exchange sessions", &err))?
                    .try_get("cnt")
                    .map_err(|err| map_sqlx_err("read ephemeral exchange session recount", &err))?;
        }

        if total_count >= max_sessions_i64 {
            let needed = total_count
                .saturating_sub(max_sessions_i64)
                .saturating_add(1);
            sqlx::query(
                "DELETE FROM ephemeral_exchange_sessions \
                 WHERE exchange_session_id IN ( \
                     SELECT exchange_session_id \
                     FROM ephemeral_exchange_sessions \
                     WHERE consumed_at IS NOT NULL \
                     ORDER BY consumed_at ASC, issued_at ASC \
                     LIMIT $1 \
                 )",
            )
            .bind(needed)
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                map_sqlx_err("reclaim oldest consumed ephemeral exchange sessions", &err)
            })?;

            let active_row = sqlx::query(
                "SELECT COUNT(*)::BIGINT AS cnt \
                 FROM ephemeral_exchange_sessions",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| map_sqlx_err("count remaining ephemeral exchange sessions", &err))?;
            let remaining_count: i64 = active_row.try_get("cnt").map_err(|err| {
                map_sqlx_err("read remaining ephemeral exchange session count", &err)
            })?;

            if remaining_count >= max_sessions_i64 {
                // Persist cleanup before rejecting so repeated floods do not re-scan deleted rows.
                tx.commit()
                    .await
                    .map_err(|err| map_sqlx_err("commit exchange session cleanup tx", &err))?;
                return Err(ServerError::TooManyRequests {
                    code: "EXCHANGE_SESSION_CAPACITY_EXCEEDED",
                    message: "too many active key-exchange sessions; retry shortly".to_owned(),
                    retry_after_secs: 5,
                });
            }
        }

        // Step 3: Insert new session row and commit.
        sqlx::query(
            "INSERT INTO ephemeral_exchange_sessions \
             (exchange_session_id, retrieval_nonce_hash, user_id, session_id, \
              device_id, workspace_id, resource_id, issued_at, expires_at, consumed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL)",
        )
        .bind(exchange_session_id)
        .bind(nonce_hash.as_slice())
        .bind(user_id.as_str())
        .bind(session_id)
        .bind(device_id.as_str())
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(issued_at)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("insert ephemeral exchange session", &err))?;

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit create exchange session tx", &err))?;

        Ok(EphemeralExchangeSession {
            exchange_session_id,
            retrieval_nonce,
            user_id,
            session_id,
            device_id,
            workspace_id,
            resource_id,
            issued_at,
            expires_at,
            consumed_at: None,
        })
    }

    async fn consume_session(
        &self,
        binding: &ExchangeSessionBinding<'_>,
    ) -> Result<Result<String, &'static str>, ServerError> {
        if binding.expected_nonce.trim().is_empty() {
            return Ok(Err("EXCHANGE_SESSION_NONCE_MISMATCH"));
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin consume exchange session tx", &err))?;

        let Some(row) = sqlx::query(
            "SELECT retrieval_nonce_hash, user_id, session_id, device_id, \
                    workspace_id, resource_id, expires_at, consumed_at \
             FROM ephemeral_exchange_sessions \
             WHERE exchange_session_id = $1 \
             FOR UPDATE",
        )
        .bind(binding.exchange_session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("select ephemeral exchange session for update", &err))?
        else {
            return Ok(Err("EXCHANGE_SESSION_INVALID"));
        };

        let stored_hash: Vec<u8> = row
            .try_get("retrieval_nonce_hash")
            .map_err(|e| map_sqlx_err("read exchange.retrieval_nonce_hash", &e))?;
        let stored_user_id: String = row
            .try_get("user_id")
            .map_err(|e| map_sqlx_err("read exchange.user_id", &e))?;
        let stored_session_id: Uuid = row
            .try_get("session_id")
            .map_err(|e| map_sqlx_err("read exchange.session_id", &e))?;
        let stored_device_id: String = row
            .try_get("device_id")
            .map_err(|e| map_sqlx_err("read exchange.device_id", &e))?;
        let stored_workspace_id: String = row
            .try_get("workspace_id")
            .map_err(|e| map_sqlx_err("read exchange.workspace_id", &e))?;
        let stored_resource_id: String = row
            .try_get("resource_id")
            .map_err(|e| map_sqlx_err("read exchange.resource_id", &e))?;
        let expires_at: DateTime<Utc> = row
            .try_get("expires_at")
            .map_err(|e| map_sqlx_err("read exchange.expires_at", &e))?;
        let consumed_at: Option<DateTime<Utc>> = row
            .try_get("consumed_at")
            .map_err(|e| map_sqlx_err("read exchange.consumed_at", &e))?;

        if stored_user_id != binding.user_id.as_str()
            || stored_session_id != binding.session_id
            || stored_device_id != binding.device_id.as_str()
            || stored_workspace_id != binding.workspace_id.as_str()
            || stored_resource_id != binding.resource_id.as_str()
        {
            return Ok(Err("EXCHANGE_SESSION_MISMATCH"));
        }

        let expected_hash = hash_token(binding.expected_nonce);
        let nonce_matches: bool = stored_hash.as_slice().ct_eq(&expected_hash).into();
        if !nonce_matches {
            return Ok(Err("EXCHANGE_SESSION_NONCE_MISMATCH"));
        }

        if consumed_at.is_some() {
            return Ok(Err("EXCHANGE_SESSION_REPLAYED"));
        }

        if binding.now > expires_at {
            return Ok(Err("EXCHANGE_SESSION_EXPIRED"));
        }

        let consumed_now = truncate_to_micros(binding.now);
        sqlx::query(
            "UPDATE ephemeral_exchange_sessions \
             SET consumed_at = $2 \
             WHERE exchange_session_id = $1 AND consumed_at IS NULL",
        )
        .bind(binding.exchange_session_id)
        .bind(consumed_now)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("mark ephemeral exchange session consumed", &err))?;

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit consume exchange session tx", &err))?;

        Ok(Ok(binding.expected_nonce.to_owned()))
    }
}

/// Minimum interval in seconds between opportunistic expired-row prunes in
/// [`PostgresDpopNonceStore`] to prevent hot-path write amplification.
const DPOP_NONCE_PRUNE_INTERVAL_SECS: i64 = 10;

/// Multi-replica PostgreSQL [`DpopNonceStore`] backed by `dpop_seen_nonces` (Migration `0010`).
#[derive(Debug)]
pub struct PostgresDpopNonceStore {
    pool: PgPool,
    last_prune_unix_secs: AtomicI64,
}

impl PostgresDpopNonceStore {
    /// Wraps an existing `sqlx::PgPool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self {
            pool,
            last_prune_unix_secs: AtomicI64::new(i64::MIN),
        }
    }

    /// Deletes up to 5,000 expired rows (`expires_at <= now`) per call from `dpop_seen_nonces`
    /// using a `ctid`-bounded subquery so inline pruning never causes long-running table locks
    /// or unbounded WAL spikes.
    pub async fn prune_expired(&self, now: DateTime<Utc>) -> Result<u64, ServerError> {
        let deleted = sqlx::query(
            "DELETE FROM dpop_seen_nonces \
             WHERE ctid IN ( \
                 SELECT ctid FROM dpop_seen_nonces WHERE expires_at <= $1 LIMIT 5000 \
             )",
        )
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("prune expired dpop_seen_nonces", &err))?
        .rows_affected();
        Ok(deleted)
    }

    async fn maybe_prune_expired(&self, now: DateTime<Utc>) {
        let now_secs = now.timestamp();
        let prev = self.last_prune_unix_secs.load(Ordering::Relaxed);
        if now_secs.saturating_sub(prev) < DPOP_NONCE_PRUNE_INTERVAL_SECS {
            return;
        }
        if self
            .last_prune_unix_secs
            .compare_exchange(prev, now_secs, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
            && let Err(err) = self.prune_expired(now).await
        {
            tracing::warn!(
                error = %err,
                "opportunistic pruning of expired dpop_seen_nonces failed"
            );
        }
    }
}

#[async_trait]
impl DpopNonceStore for PostgresDpopNonceStore {
    async fn check_and_insert_nonce(
        &self,
        device_id: &DeviceId,
        nonce_hash: [u8; 32],
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        self.maybe_prune_expired(now).await;

        let affected = sqlx::query(
            "INSERT INTO dpop_seen_nonces (device_id, nonce_hash, expires_at, seen_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (device_id, nonce_hash) DO UPDATE \
                 SET expires_at = EXCLUDED.expires_at, \
                     seen_at = EXCLUDED.seen_at \
                 WHERE dpop_seen_nonces.expires_at <= $4",
        )
        .bind(device_id.as_str())
        .bind(nonce_hash.as_slice())
        .bind(expires_at)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("insert dpop_seen_nonces", &err))?
        .rows_affected();

        if affected == 0 {
            return Err(ServerError::DpopReplayDetected);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_migration_splits_into_expected_ddl_statements() {
        let statements = split_sql_statements(MIGRATION_0001_SQL);
        assert_eq!(statements.len(), 9);
        assert!(statements[0].starts_with("CREATE TABLE IF NOT EXISTS accounts"));
        assert!(
            statements
                .iter()
                .any(|s| s.starts_with("CREATE TABLE IF NOT EXISTS totp_enrollments"))
        );
        assert!(
            statements
                .iter()
                .any(|s| s.starts_with("CREATE TABLE IF NOT EXISTS step_up_assertions"))
        );
    }

    #[test]
    fn migration_0002_defines_all_policy_and_key_vault_tables_with_zero_plaintext_columns() {
        let statements = split_sql_statements(MIGRATION_0002_SQL);
        for table in [
            "device_public_keys",
            "workspace_roles",
            "abac_policies",
            "opaque_resources",
            "wrapped_key_envelopes",
            "audit_log",
        ] {
            let prefix = format!("CREATE TABLE IF NOT EXISTS {table}");
            assert!(
                statements.iter().any(|s| s.starts_with(&prefix)),
                "missing table DDL for `{table}` in 0002_policy_and_key_vault.sql"
            );
        }

        // Zero-knowledge schema invariant: no column may store plaintext filenames,
        // plaintext document content, or raw symmetric keys.
        let sql_without_comments: String = MIGRATION_0002_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();
        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0002 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0003_defines_ephemeral_exchange_sessions_with_hashed_nonces() {
        let statements = split_sql_statements(MIGRATION_0003_SQL);
        assert_eq!(statements.len(), 3);
        assert!(
            statements[0].starts_with("CREATE TABLE IF NOT EXISTS ephemeral_exchange_sessions")
        );
        let lower = MIGRATION_0003_SQL.to_ascii_lowercase();
        assert!(lower.contains("retrieval_nonce_hash bytea not null"));
        assert!(!lower.contains("retrieval_nonce text"));
    }

    #[test]
    fn migration_0004_adds_hardware_isolation_posture_with_zero_plaintext_columns() {
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 14);
        assert_eq!(EMBEDDED_MIGRATIONS[3].0, 4);
        assert_eq!(EMBEDDED_MIGRATIONS[3].1, "0004_device_hardware_isolation");

        let statements = split_sql_statements(MIGRATION_0004_SQL);
        assert_eq!(statements.len(), 1);
        assert!(statements[0].starts_with("ALTER TABLE device_public_keys"));

        let sql_without_comments: String = MIGRATION_0004_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(
            sql_without_comments.contains("add column if not exists hardware_isolation_posture")
        );
        assert!(sql_without_comments.contains("default 'software_only'"));
        for posture in [
            "'software_only'",
            "'windows_vbs_enclave'",
            "'apple_secure_enclave'",
            "'linux_kernel_hardened'",
        ] {
            assert!(
                sql_without_comments.contains(posture),
                "migration 0004 missing CHECK constraint posture {posture}"
            );
        }

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0004 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0005_defines_workspace_wrapped_deks_with_zero_plaintext_columns() {
        assert_eq!(EMBEDDED_MIGRATIONS[4].0, 5);
        assert_eq!(EMBEDDED_MIGRATIONS[4].1, "0005_workspace_wrapped_file_keys");

        let statements = split_sql_statements(MIGRATION_0005_SQL);
        assert_eq!(statements.len(), 4);
        assert!(statements[0].starts_with("CREATE TABLE IF NOT EXISTS workspace_wrapped_deks"));
        assert!(
            statements[1].starts_with(
                "CREATE INDEX IF NOT EXISTS idx_workspace_wrapped_deks_resource_active"
            )
        );
        assert!(statements[2].starts_with(
            "CREATE INDEX IF NOT EXISTS idx_workspace_wrapped_deks_workspace_wk_version"
        ));
        assert!(statements[3].starts_with(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_opaque_resources_single_manifest_per_workspace"
        ));

        let sql_without_comments: String = MIGRATION_0005_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(sql_without_comments.contains("unique (workspace_id, resource_id, key_version)"));
        assert!(
            sql_without_comments.contains(
                "references opaque_resources (workspace_id, resource_id) on delete cascade"
            )
        );
        assert!(sql_without_comments.contains("octet_length(nonce) = 12"));
        assert!(sql_without_comments.contains("octet_length(wrapped_dek_ciphertext) >= 32"));
        assert!(sql_without_comments.contains("octet_length(integrity_tag) = 16"));
        assert!(sql_without_comments.contains("octet_length(aad_context) > 0"));
        assert!(
            sql_without_comments.contains("uq_opaque_resources_single_manifest_per_workspace")
                && sql_without_comments.contains(
                    "where resource_id in ('res_workspace_manifest', '__workspace_manifest__')"
                )
        );

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0005 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0006_forbids_manifest_resources_in_workspace_wrapped_deks() {
        assert_eq!(EMBEDDED_MIGRATIONS[5].0, 6);
        assert_eq!(
            EMBEDDED_MIGRATIONS[5].1,
            "0006_workspace_wrapped_deks_non_manifest_check"
        );

        let statements = split_sql_statements(MIGRATION_0006_SQL);
        assert_eq!(statements.len(), 2);
        assert!(statements[0].starts_with("ALTER TABLE workspace_wrapped_deks"));
        assert!(statements[1].starts_with("ALTER TABLE workspace_wrapped_deks"));

        let sql_without_comments: String = MIGRATION_0006_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(sql_without_comments.contains("chk_workspace_wrapped_deks_non_manifest_resource"));
        assert!(sql_without_comments.contains(
            "check (resource_id not in ('res_workspace_manifest', '__workspace_manifest__'))"
        ));
    }

    #[test]
    fn migration_0007_adds_post_quantum_hybrid_kem_columns_and_checks() {
        assert_eq!(EMBEDDED_MIGRATIONS[6].0, 7);
        assert_eq!(EMBEDDED_MIGRATIONS[6].1, "0007_post_quantum_hybrid_kem");

        let statements = split_sql_statements(MIGRATION_0007_SQL);
        assert_eq!(statements.len(), 16);
        assert!(
            statements
                .iter()
                .all(|stmt| stmt.starts_with("ALTER TABLE device_public_keys")
                    || stmt.starts_with("ALTER TABLE wrapped_key_envelopes"))
        );

        let sql_without_comments: String = MIGRATION_0007_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(!sql_without_comments.contains("do $$"));
        assert!(
            sql_without_comments.contains("add column if not exists public_key_mlkem768 bytea")
        );
        assert!(sql_without_comments.contains("octet_length(public_key_mlkem768) = 1184"));
        assert!(sql_without_comments.contains("'x25519-mlkem768'"));
        assert!(sql_without_comments.contains("add column if not exists kem_ciphertext bytea"));
        assert!(sql_without_comments.contains("octet_length(kem_ciphertext) = 1088"));
        assert!(sql_without_comments.contains("'x25519-mlkem768-hkdf-sha256-aes-256-gcm'"));
        assert!(sql_without_comments.contains("'x25519-mlkem768-hkdf-sha256-chacha20-poly1305'"));
        assert!(sql_without_comments.contains("device_public_keys_algorithm_check"));
        assert!(sql_without_comments.contains("wrapped_key_envelopes_wrap_algorithm_check"));

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
            "secret_seed",
            "decaps_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0007 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0008_adds_totp_enrollment_generation_and_bounds() {
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 14);
        assert_eq!(EMBEDDED_MIGRATIONS[7].0, 8);
        assert_eq!(
            EMBEDDED_MIGRATIONS[7].1,
            "0008_totp_enrollment_generation_and_bounds"
        );

        let statements = split_sql_statements(MIGRATION_0008_SQL);
        assert_eq!(statements.len(), 9);
        assert!(
            statements[..4]
                .iter()
                .all(|stmt| stmt.starts_with("ALTER TABLE totp_enrollments"))
        );
        assert!(
            statements[4..]
                .iter()
                .all(|stmt| stmt.starts_with("CREATE INDEX IF NOT EXISTS"))
        );

        let sql_without_comments: String = MIGRATION_0008_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(!sql_without_comments.contains("do $$"));
        assert!(
            sql_without_comments.contains(
                "add column if not exists enrollment_generation bigint not null default 1"
            )
        );
        assert!(sql_without_comments.contains("check (enrollment_generation >= 1)"));
        assert!(
            sql_without_comments
                .contains("add column if not exists updated_at timestamptz not null default now()")
        );
        assert!(
            sql_without_comments.contains("add column if not exists enrolled_by_session_id uuid")
        );
        assert!(
            sql_without_comments.contains("references sessions (session_id) on delete set null")
        );
        assert!(
            sql_without_comments
                .contains("add column if not exists pending_expires_at timestamptz")
        );
        assert!(sql_without_comments.contains("idx_sessions_user_created"));
        assert!(sql_without_comments.contains("idx_ephemeral_exchange_sessions_active"));
        assert!(sql_without_comments.contains("idx_ephemeral_exchange_sessions_user_expires"));
        assert!(sql_without_comments.contains("idx_totp_enrollments_pending_session"));
        assert!(sql_without_comments.contains("idx_device_public_keys_user_enrolled"));

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
            "secret_seed",
            "decaps_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0008 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0010_adds_dpop_keys_session_binding_and_nonce_cache() {
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 14);
        assert_eq!(EMBEDDED_MIGRATIONS[9].0, 10);
        assert_eq!(
            EMBEDDED_MIGRATIONS[9].1,
            "0010_dpop_and_session_device_binding"
        );

        let statements = split_sql_statements(MIGRATION_0010_SQL);
        assert_eq!(statements.len(), 7);
        assert!(statements[0].starts_with("ALTER TABLE device_public_keys"));
        assert!(statements[1].starts_with("ALTER TABLE device_public_keys"));
        assert!(statements[2].starts_with("ALTER TABLE device_public_keys"));
        assert!(statements[3].starts_with("ALTER TABLE sessions"));
        assert!(statements[4].starts_with("CREATE INDEX IF NOT EXISTS idx_sessions_device_id"));
        assert!(statements[5].starts_with("CREATE TABLE IF NOT EXISTS dpop_seen_nonces"));
        assert!(
            statements[6].starts_with("CREATE INDEX IF NOT EXISTS idx_dpop_seen_nonces_expires_at")
        );

        let sql_without_comments: String = MIGRATION_0010_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(!sql_without_comments.contains("do $$"));
        assert!(sql_without_comments.contains("add column if not exists public_key_ed25519 bytea"));
        assert!(sql_without_comments.contains("chk_device_public_keys_ed25519_len"));
        assert!(sql_without_comments.contains(
            "check (public_key_ed25519 is null or octet_length(public_key_ed25519) = 32)"
        ));
        assert!(sql_without_comments.contains(
            "add column if not exists device_id text references device_public_keys (device_id) on delete set null"
        ));
        assert!(sql_without_comments.contains("primary key (device_id, nonce_hash)"));
        assert!(sql_without_comments.contains("octet_length(nonce_hash) = 32"));
        // Verify dpop_seen_nonces.device_id intentionally omits any FOREIGN KEY constraint.
        let nonce_table_sql = statements[5].to_ascii_lowercase();
        assert!(
            !nonce_table_sql.contains("references"),
            "dpop_seen_nonces must NOT have a foreign key on device_id"
        );

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
            "secret_seed",
            "signing_key",
            "private_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0010 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0011_adds_wkek_epoch_status_and_partial_stale_index() {
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 14);
        assert_eq!(EMBEDDED_MIGRATIONS[10].0, 11);
        assert_eq!(
            EMBEDDED_MIGRATIONS[10].1,
            "0011_stale_wkek_epoch_enforcement"
        );

        let statements = split_sql_statements(MIGRATION_0011_SQL);
        assert_eq!(statements.len(), 8);
        assert!(
            statements[..7]
                .iter()
                .all(|stmt| stmt.starts_with("ALTER TABLE opaque_resources"))
        );
        assert!(
            statements[7].starts_with("CREATE INDEX IF NOT EXISTS idx_opaque_resources_stale_wkek")
        );

        let sql_without_comments: String = MIGRATION_0011_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(!sql_without_comments.contains("do $$"));
        assert!(
            sql_without_comments.contains(
                "add column if not exists wkek_epoch_status text not null default 'active'"
            )
        );
        assert!(sql_without_comments.contains("chk_opaque_resources_wkek_epoch_status"));
        assert!(sql_without_comments.contains("check (wkek_epoch_status in ('active', 'stale'))"));
        assert!(sql_without_comments.contains("add column if not exists wkek_stale_reason text"));
        assert!(
            sql_without_comments.contains("add column if not exists wkek_stale_since timestamptz")
        );
        assert!(sql_without_comments.contains("chk_opaque_resources_wkek_stale_consistency"));
        assert!(sql_without_comments.contains("idx_opaque_resources_stale_wkek"));
        assert!(sql_without_comments.contains("where wkek_epoch_status = 'stale'"));
        assert!(
            sql_without_comments
                .contains("resource_id in ('res_workspace_manifest', '__workspace_manifest__')")
        );

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
            "secret_seed",
            "signing_key",
            "private_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0011 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0012_adds_signed_rosters_workspace_authority_and_wkek_commitments() {
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 14);
        assert_eq!(EMBEDDED_MIGRATIONS[11].0, 12);
        assert_eq!(
            EMBEDDED_MIGRATIONS[11].1,
            "0012_signed_rosters_and_workspace_authority"
        );

        let statements = split_sql_statements(MIGRATION_0012_SQL);
        assert_eq!(statements.len(), 10);
        assert!(
            statements[..6]
                .iter()
                .all(|stmt| stmt.starts_with("ALTER TABLE device_public_keys"))
        );
        assert!(statements[6].starts_with("CREATE TABLE IF NOT EXISTS account_root_identities"));
        assert!(statements[7].starts_with("CREATE TABLE IF NOT EXISTS device_roster_statements"));
        assert!(
            statements[8].starts_with("CREATE TABLE IF NOT EXISTS workspace_authority_statements")
        );
        assert!(
            statements[9]
                .starts_with("CREATE TABLE IF NOT EXISTS workspace_wkek_epoch_commitments")
        );

        let sql_without_comments: String = MIGRATION_0012_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(!sql_without_comments.contains("do $$"));
        assert!(!sql_without_comments.contains("$$"));
        assert!(sql_without_comments.contains("'pending_approval'"));
        assert!(sql_without_comments.contains("octet_length(pq_signing_pk) = 1952"));
        assert!(sql_without_comments.contains("octet_length(pq_signature) = 3309"));
        assert!(sql_without_comments.contains("genesis_wk_version"));
        assert!(
            sql_without_comments.contains("signer_device_id is null and signer_roster_seq = 0")
        );
        assert!(
            sql_without_comments
                .contains("signer_device_id is not null and signer_roster_seq >= 1")
        );
        assert!(sql_without_comments.contains("on delete restrict"));

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
            "secret_seed",
            "signing_key",
            "private_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0012 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0013_adds_blob_commitments_and_audit_checkpoints() {
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 14);
        assert_eq!(EMBEDDED_MIGRATIONS[12].0, 13);
        assert_eq!(
            EMBEDDED_MIGRATIONS[12].1,
            "0013_blob_commitments_and_audit_checkpoints"
        );

        let statements = split_sql_statements(MIGRATION_0013_SQL);
        assert_eq!(statements.len(), 36);
        assert!(
            statements[..33]
                .iter()
                .all(|stmt| stmt.starts_with("ALTER TABLE opaque_resources"))
        );
        assert!(statements[33].starts_with("CREATE TABLE IF NOT EXISTS audit_log_checkpoints"));
        assert!(
            statements[34]
                .starts_with("CREATE INDEX IF NOT EXISTS idx_audit_log_checkpoints_head_seq")
        );
        assert!(
            statements[35]
                .starts_with("CREATE INDEX IF NOT EXISTS idx_audit_log_checkpoints_unanchored")
        );

        let sql_without_comments: String = MIGRATION_0013_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(!sql_without_comments.contains("do $$"));
        assert!(!sql_without_comments.contains("$$"));
        assert!(sql_without_comments.contains("chk_opaque_resources_commitment_consistency"));
        assert!(sql_without_comments.contains("fk_opaque_resources_commitment_authority"));
        assert!(sql_without_comments.contains("octet_length(commitment_pq_signature) = 3309"));
        assert!(sql_without_comments.contains("audit_log_checkpoints"));
        assert!(sql_without_comments.contains("where external_anchor_uri is null"));
        assert!(sql_without_comments.contains("on delete restrict"));

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
            "secret_seed",
            "signing_key",
            "private_key",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0013 must never contain column `{forbidden_col}`"
            );
        }
    }

    #[test]
    fn migration_0014_defines_document_edit_leases_with_zero_plaintext_columns() {
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 14);
        assert_eq!(EMBEDDED_MIGRATIONS[13].0, 14);
        assert_eq!(EMBEDDED_MIGRATIONS[13].1, "0014_document_edit_leases");

        let statements = split_sql_statements(MIGRATION_0014_SQL);
        assert_eq!(statements.len(), 4);
        assert!(statements[0].starts_with("CREATE TABLE IF NOT EXISTS document_edit_leases"));
        assert!(
            statements[1]
                .starts_with("CREATE INDEX IF NOT EXISTS idx_document_edit_leases_expires_at")
        );
        assert!(
            statements[2]
                .starts_with("CREATE INDEX IF NOT EXISTS idx_document_edit_leases_holder_user")
        );
        assert!(
            statements[3]
                .starts_with("CREATE INDEX IF NOT EXISTS idx_document_edit_leases_holder_device")
        );

        let raw_lower = MIGRATION_0014_SQL.to_ascii_lowercase();
        let sql_without_comments: String = MIGRATION_0014_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();

        assert!(!raw_lower.contains("do $$"));
        assert!(!raw_lower.contains("$$"));
        assert!(sql_without_comments.contains("primary key (workspace_id, resource_id)"));
        assert!(sql_without_comments.contains("references accounts (user_id) on delete cascade"));
        assert!(
            sql_without_comments
                .contains("references device_public_keys (device_id) on delete cascade")
        );
        assert!(
            sql_without_comments.contains(
                "references opaque_resources (workspace_id, resource_id) on delete cascade"
            )
        );
        assert!(sql_without_comments.contains("chk_document_edit_leases_non_manifest_resource"));
        assert!(sql_without_comments.contains(
            "check (resource_id not in ('res_workspace_manifest', '__workspace_manifest__'))"
        ));
        assert!(sql_without_comments.contains("chk_document_edit_leases_expiry_after_acquired"));
        assert!(sql_without_comments.contains("check (expires_at > acquired_at)"));
        assert!(sql_without_comments.contains("idx_document_edit_leases_expires_at"));
        assert!(sql_without_comments.contains("idx_document_edit_leases_holder_user"));
        assert!(sql_without_comments.contains("idx_document_edit_leases_holder_device"));

        for forbidden_col in [
            "filename",
            "file_name",
            "document_content",
            "plaintext",
            "raw_key",
            "unwrapped_key",
            "symmetric_key",
            "secret_seed",
            "decaps_key",
            "signing_key",
            "private_key",
            "virtual_path",
            "title",
        ] {
            assert!(
                !sql_without_comments.contains(forbidden_col),
                "migration 0014 SQL must never contain `{forbidden_col}`"
            );
            assert!(
                !raw_lower.contains(forbidden_col),
                "migration 0014 raw text must never contain `{forbidden_col}`"
            );
        }
    }

    #[tokio::test]
    async fn in_memory_create_session_rejects_stale_credentials_version_and_inactive_account() {
        let store = InMemoryIdentityStore::new();
        let now = Utc::now();
        let user_id = UserId::new("usr_cred_guard_1").unwrap();
        store
            .create_account(AccountRecord {
                user_id: user_id.clone(),
                username: "cred_guard@veil.test".to_owned(),
                password_hash: "$argon2id$dummy".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                credentials_version: 2,
                created_at: now,
                updated_at: now,
                status_changed_at: None,
            })
            .await
            .unwrap();

        let limits = SessionCreationLimits {
            max_active_per_user: 4,
            max_retained_per_user: 8,
        };
        let make_session = |sid: Uuid| SessionRecord {
            session_id: sid,
            user_id: user_id.clone(),
            device_id: None,
            access_token_hash: [1u8; 32],
            refresh_token_hash: [2u8; 32],
            access_expires_at: now + TimeDelta::seconds(900),
            refresh_expires_at: now + TimeDelta::seconds(3600),
            revoked_at: None,
            created_at: now,
            last_refreshed_at: None,
        };

        // Stale credentials_version (1 != 2) must be rejected atomically.
        let stale = store
            .create_session(make_session(Uuid::new_v4()), 1, limits)
            .await;
        assert!(matches!(stale, Err(ServerError::InvalidCredentials)));

        // Matching version succeeds.
        store
            .create_session(make_session(Uuid::new_v4()), 2, limits)
            .await
            .unwrap();

        // Suspended account rejects create_session atomically.
        store
            .set_account_status(&user_id, AccountStatus::Suspended, now)
            .await
            .unwrap();
        let suspended = store
            .create_session(make_session(Uuid::new_v4()), 2, limits)
            .await;
        assert!(matches!(
            suspended,
            Err(ServerError::AccountInactive {
                status: AccountStatus::Suspended
            })
        ));

        // Revoked account rejects create_session atomically.
        store
            .set_account_status(&user_id, AccountStatus::Revoked, now)
            .await
            .unwrap();
        let revoked = store
            .create_session(make_session(Uuid::new_v4()), 2, limits)
            .await;
        assert!(matches!(
            revoked,
            Err(ServerError::AccountInactive {
                status: AccountStatus::Revoked
            })
        ));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn in_memory_rotate_password_hash_enforces_version_session_and_totp_guards() {
        let store = InMemoryIdentityStore::new();
        let now = Utc::now();
        let user_id = UserId::new("usr_rot_guard_1").unwrap();
        store
            .create_account(AccountRecord {
                user_id: user_id.clone(),
                username: "rot_guard@veil.test".to_owned(),
                password_hash: "$argon2id$v1".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
                status_changed_at: None,
            })
            .await
            .unwrap();

        let limits = SessionCreationLimits {
            max_active_per_user: 4,
            max_retained_per_user: 8,
        };
        let keep_sid = Uuid::new_v4();
        store
            .create_session(
                SessionRecord {
                    session_id: keep_sid,
                    user_id: user_id.clone(),
                    device_id: None,
                    access_token_hash: [3u8; 32],
                    refresh_token_hash: [4u8; 32],
                    access_expires_at: now + TimeDelta::seconds(900),
                    refresh_expires_at: now + TimeDelta::seconds(3600),
                    revoked_at: None,
                    created_at: now,
                    last_refreshed_at: None,
                },
                1,
                limits,
            )
            .await
            .unwrap();

        // Stale credentials_version -> 409 CREDENTIALS_CONFLICT.
        let stale = store
            .rotate_password_hash(PasswordRotation {
                user_id: user_id.clone(),
                expected_credentials_version: 0,
                new_password_hash: "$argon2id$v2".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: None,
                now,
            })
            .await;
        assert!(matches!(
            stale,
            Err(ServerError::Conflict {
                code: "CREDENTIALS_CONFLICT",
                ..
            })
        ));

        // Expired keep_session -> SessionExpired.
        let expired = store
            .rotate_password_hash(PasswordRotation {
                user_id: user_id.clone(),
                expected_credentials_version: 1,
                new_password_hash: "$argon2id$v2".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: None,
                now: now + TimeDelta::seconds(901),
            })
            .await;
        assert!(matches!(expired, Err(ServerError::SessionExpired)));

        // Enroll and confirm TOTP -> rotation without live step_up_assertion_id MUST fail closed.
        let enrollment_gen = store
            .upsert_totp_enrollment(
                TotpEnrollmentRecord {
                    user_id: user_id.clone(),
                    encrypted_seed: vec![1, 2, 3],
                    seed_nonce: [9u8; 12],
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
                    enrolled_by_session_id: Some(keep_sid),
                    pending_expires_at: Some(now + TimeDelta::seconds(600)),
                },
                1,
                now,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .record_totp_success(&user_id, enrollment_gen, Some(keep_sid), 100, true, now)
                .await
                .unwrap(),
            TotpCommitOutcome::Accepted
        );

        let missing_step_up = store
            .rotate_password_hash(PasswordRotation {
                user_id: user_id.clone(),
                expected_credentials_version: 1,
                new_password_hash: "$argon2id$v2".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: None,
                now,
            })
            .await;
        assert!(matches!(
            missing_step_up,
            Err(ServerError::TotpStepUpRequired)
        ));

        // Unknown step_up_assertion_id -> TotpStepUpInvalid.
        let unknown_step_up = store
            .rotate_password_hash(PasswordRotation {
                user_id: user_id.clone(),
                expected_credentials_version: 1,
                new_password_hash: "$argon2id$v2".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: Some(Uuid::new_v4()),
                now,
            })
            .await;
        assert!(matches!(
            unknown_step_up,
            Err(ServerError::TotpStepUpInvalid)
        ));

        // Expired step_up_assertion_id -> TotpStepUpExpired.
        let expired_step_up_id = Uuid::new_v4();
        store
            .create_step_up_assertion(StepUpRecord {
                assertion_id: expired_step_up_id,
                session_id: keep_sid,
                user_id: user_id.clone(),
                token_hash: [0x51; 32],
                verified_time_step: 100,
                issued_at: now - TimeDelta::seconds(300),
                expires_at: now - TimeDelta::seconds(1),
                revoked_at: None,
            })
            .await
            .unwrap();
        let expired_step_up = store
            .rotate_password_hash(PasswordRotation {
                user_id: user_id.clone(),
                expected_credentials_version: 1,
                new_password_hash: "$argon2id$v2".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: Some(expired_step_up_id),
                now,
            })
            .await;
        assert!(matches!(
            expired_step_up,
            Err(ServerError::TotpStepUpExpired)
        ));

        // Revoked step_up_assertion_id -> TotpStepUpInvalid.
        let revoked_step_up_id = Uuid::new_v4();
        store
            .create_step_up_assertion(StepUpRecord {
                assertion_id: revoked_step_up_id,
                session_id: keep_sid,
                user_id: user_id.clone(),
                token_hash: [0x52; 32],
                verified_time_step: 101,
                issued_at: now,
                expires_at: now + TimeDelta::seconds(300),
                revoked_at: Some(now),
            })
            .await
            .unwrap();
        let revoked_step_up = store
            .rotate_password_hash(PasswordRotation {
                user_id: user_id.clone(),
                expected_credentials_version: 1,
                new_password_hash: "$argon2id$v2".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: Some(revoked_step_up_id),
                now,
            })
            .await;
        assert!(matches!(
            revoked_step_up,
            Err(ServerError::TotpStepUpInvalid)
        ));

        // With a live, unrevoked, unexpired step_up_assertion_id bound to keep_sid, rotation succeeds.
        let live_step_up_id = Uuid::new_v4();
        store
            .create_step_up_assertion(StepUpRecord {
                assertion_id: live_step_up_id,
                session_id: keep_sid,
                user_id: user_id.clone(),
                token_hash: [0x53; 32],
                verified_time_step: 102,
                issued_at: now,
                expires_at: now + TimeDelta::seconds(300),
                revoked_at: None,
            })
            .await
            .unwrap();
        let (new_ver, _) = store
            .rotate_password_hash(PasswordRotation {
                user_id: user_id.clone(),
                expected_credentials_version: 1,
                new_password_hash: "$argon2id$v2".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: Some(live_step_up_id),
                now,
            })
            .await
            .unwrap();
        assert_eq!(new_ver, 2);

        // Revoked keep_session fails with SessionRevoked.
        store.revoke_session(keep_sid, now).await.unwrap();
        let revoked_keep = store
            .rotate_password_hash(PasswordRotation {
                user_id,
                expected_credentials_version: 2,
                new_password_hash: "$argon2id$v3".to_owned(),
                keep_session_id: keep_sid,
                step_up_assertion_id: Some(live_step_up_id),
                now,
            })
            .await;
        assert!(matches!(revoked_keep, Err(ServerError::SessionRevoked)));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn in_memory_totp_enrollment_generation_guards_upsert_success_and_failure() {
        let store = InMemoryIdentityStore::new();
        let now = Utc::now();
        let user_id = UserId::new("usr_totp_gen_1").unwrap();
        let sid_a = Uuid::new_v4();
        let sid_b = Uuid::new_v4();

        store
            .create_account(AccountRecord {
                user_id: user_id.clone(),
                username: "totp_gen@veil.test".to_owned(),
                password_hash: "$argon2id$v1".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
                status_changed_at: None,
            })
            .await
            .unwrap();
        let limits = SessionCreationLimits {
            max_active_per_user: 4,
            max_retained_per_user: 8,
        };
        for (idx, sid) in [(1u8, sid_a), (2u8, sid_b)] {
            store
                .create_session(
                    SessionRecord {
                        session_id: sid,
                        user_id: user_id.clone(),
                        device_id: None,
                        access_token_hash: [0x60 + idx; 32],
                        refresh_token_hash: [0x70 + idx; 32],
                        access_expires_at: now + TimeDelta::seconds(900),
                        refresh_expires_at: now + TimeDelta::seconds(3600),
                        revoked_at: None,
                        created_at: now,
                        last_refreshed_at: None,
                    },
                    1,
                    limits,
                )
                .await
                .unwrap();
        }

        let mk_pending = |sid: Uuid, exp: DateTime<Utc>| TotpEnrollmentRecord {
            user_id: user_id.clone(),
            encrypted_seed: vec![7u8; 32],
            seed_nonce: [4u8; 12],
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
            enrolled_by_session_id: Some(sid),
            pending_expires_at: Some(exp),
        };

        // Stale credentials_version -> 409 CREDENTIALS_CONFLICT (closes TOCTOU).
        assert!(matches!(
            store
                .upsert_totp_enrollment(mk_pending(sid_a, now + TimeDelta::seconds(300)), 99, now)
                .await,
            Err(ServerError::Conflict {
                code: "CREDENTIALS_CONFLICT",
                ..
            })
        ));
        // Nonexistent session -> SessionInvalid (never FK 500).
        assert!(matches!(
            store
                .upsert_totp_enrollment(
                    mk_pending(Uuid::new_v4(), now + TimeDelta::seconds(300)),
                    1,
                    now
                )
                .await,
            Err(ServerError::SessionInvalid)
        ));
        // Expired session -> SessionExpired.
        assert!(matches!(
            store
                .upsert_totp_enrollment(
                    mk_pending(sid_a, now + TimeDelta::seconds(300)),
                    1,
                    now + TimeDelta::seconds(901)
                )
                .await,
            Err(ServerError::SessionExpired)
        ));

        let gen1 = store
            .upsert_totp_enrollment(mk_pending(sid_a, now + TimeDelta::seconds(300)), 1, now)
            .await
            .unwrap();
        assert_eq!(gen1, 1);

        // Unconfirmed re-enrollment increments generation 1 -> 2.
        let gen2 = store
            .upsert_totp_enrollment(mk_pending(sid_b, now + TimeDelta::seconds(300)), 1, now)
            .await
            .unwrap();
        assert_eq!(gen2, 2);

        // Stale gen1 failure must return EnrollmentChanged and NOT increment gen2's failure count.
        let stale_fail = store
            .record_totp_failure(&user_id, gen1, now, 3, 300)
            .await
            .unwrap();
        assert_eq!(stale_fail, TotpRateLimitState::EnrollmentChanged);
        let rec = store.find_totp_enrollment(&user_id).await.unwrap().unwrap();
        assert_eq!(rec.enrollment_generation, 2);
        assert_eq!(rec.failed_attempts, 0);
        assert!(rec.locked_until.is_none());

        // Stale gen1 confirmation must return EnrollmentChanged without confirming.
        assert_eq!(
            store
                .record_totp_success(&user_id, gen1, Some(sid_a), 50, true, now)
                .await
                .unwrap(),
            TotpCommitOutcome::EnrollmentChanged
        );
        // Wrong session for gen2 -> PendingSessionMismatch.
        assert_eq!(
            store
                .record_totp_success(&user_id, gen2, Some(sid_a), 50, true, now)
                .await
                .unwrap(),
            TotpCommitOutcome::PendingSessionMismatch
        );
        // Expired pending enrollment -> PendingExpired.
        assert_eq!(
            store
                .record_totp_success(
                    &user_id,
                    gen2,
                    Some(sid_b),
                    50,
                    true,
                    now + TimeDelta::seconds(301),
                )
                .await
                .unwrap(),
            TotpCommitOutcome::PendingExpired
        );
        // Valid gen2 + sid_b before expiry -> Accepted & confirmed.
        assert_eq!(
            store
                .record_totp_success(&user_id, gen2, Some(sid_b), 50, true, now)
                .await
                .unwrap(),
            TotpCommitOutcome::Accepted
        );
        let confirmed = store.find_totp_enrollment(&user_id).await.unwrap().unwrap();
        assert!(confirmed.confirmed);
        assert!(confirmed.enrolled_by_session_id.is_none());
        assert!(confirmed.pending_expires_at.is_none());

        // Subsequent upsert_totp_enrollment on confirmed enrollment MUST fail closed with 409.
        let overwrite = store
            .upsert_totp_enrollment(mk_pending(sid_b, now + TimeDelta::seconds(300)), 1, now)
            .await;
        assert!(matches!(
            overwrite,
            Err(ServerError::Conflict {
                code: "TOTP_ALREADY_ENROLLED",
                ..
            })
        ));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn in_memory_create_session_prunes_active_and_retained_sessions_and_cascades_step_ups() {
        let store = InMemoryIdentityStore::new();
        let t0 = Utc::now();
        let user_id = UserId::new("usr_sess_cap_1").unwrap();
        store
            .create_account(AccountRecord {
                user_id: user_id.clone(),
                username: "sess_cap@veil.test".to_owned(),
                password_hash: "$argon2id$v1".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                credentials_version: 1,
                created_at: t0,
                updated_at: t0,
                status_changed_at: None,
            })
            .await
            .unwrap();

        let limits = SessionCreationLimits {
            max_active_per_user: 2,
            max_retained_per_user: 3,
        };

        let mut sids = Vec::new();
        let mut access_hashes = Vec::new();
        let mut step_up_hashes = Vec::new();
        for idx in 0..4u8 {
            let ts = t0 + TimeDelta::seconds(i64::from(idx) * 10);
            let sid = Uuid::new_v4();
            let a_hash = [10u8 + idx; 32];
            let r_hash = [20u8 + idx; 32];
            let su_hash = [30u8 + idx; 32];
            store
                .create_session(
                    SessionRecord {
                        session_id: sid,
                        user_id: user_id.clone(),
                        device_id: None,
                        access_token_hash: a_hash,
                        refresh_token_hash: r_hash,
                        access_expires_at: ts + TimeDelta::seconds(900),
                        refresh_expires_at: ts + TimeDelta::seconds(3600),
                        revoked_at: None,
                        created_at: ts,
                        last_refreshed_at: None,
                    },
                    1,
                    limits,
                )
                .await
                .unwrap();
            store
                .create_step_up_assertion(StepUpRecord {
                    assertion_id: Uuid::new_v4(),
                    session_id: sid,
                    user_id: user_id.clone(),
                    token_hash: su_hash,
                    verified_time_step: i64::from(idx) + 1,
                    issued_at: ts,
                    expires_at: ts + TimeDelta::seconds(300),
                    revoked_at: None,
                })
                .await
                .unwrap();

            if idx == 0 {
                // Bind a pending TOTP enrollment to session 0 to verify ON DELETE SET NULL mirror.
                store
                    .upsert_totp_enrollment(
                        TotpEnrollmentRecord {
                            user_id: user_id.clone(),
                            encrypted_seed: vec![1, 2, 3],
                            seed_nonce: [5u8; 12],
                            key_version: 1,
                            enrollment_generation: 1,
                            confirmed: false,
                            last_used_time_step: None,
                            failed_attempts: 0,
                            window_started_at: None,
                            locked_until: None,
                            created_at: ts,
                            updated_at: ts,
                            confirmed_at: None,
                            enrolled_by_session_id: Some(sid),
                            pending_expires_at: Some(ts + TimeDelta::seconds(600)),
                        },
                        1,
                        ts,
                    )
                    .await
                    .unwrap();
            }

            sids.push(sid);
            access_hashes.push(a_hash);
            step_up_hashes.push(su_hash);
        }

        // After 4 logins with max_active=2, max_retained=3:
        // - Session 0 deleted (exceeded retained cap of 3), its step-up deleted, and
        //   pending totp.enrolled_by_session_id cleared to None.
        assert!(
            store
                .find_session_by_access_hash(&access_hashes[0])
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .find_step_up_by_token_hash(&step_up_hashes[0])
                .await
                .unwrap()
                .is_none()
        );
        let totp = store.find_totp_enrollment(&user_id).await.unwrap().unwrap();
        assert!(totp.enrolled_by_session_id.is_none());

        // - Session 1 retained but revoked (and its step-up revoked).
        let s1 = store
            .find_session_by_access_hash(&access_hashes[1])
            .await
            .unwrap()
            .unwrap();
        assert!(s1.revoked_at.is_some());
        let su1 = store
            .find_step_up_by_token_hash(&step_up_hashes[1])
            .await
            .unwrap()
            .unwrap();
        assert!(su1.revoked_at.is_some());

        // - Sessions 2 & 3 remain active and unrevoked.
        for idx in [2usize, 3usize] {
            let s = store
                .find_session_by_access_hash(&access_hashes[idx])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(s.session_id, sids[idx]);
            assert!(s.revoked_at.is_none());
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn in_memory_device_pagination_and_per_user_quota() {
        let store = InMemoryKeyVaultStore::with_max_devices_per_user(5);
        let user_id = UserId::new("usr_dev_quota_1").unwrap();
        let t0 = Utc::now();

        for idx in 0..5u8 {
            let dev_id = DeviceId::new(format!("dev_quota_{idx:02}")).unwrap();
            store
                .register_device_key(DevicePublicKeyRecord {
                    device_id: dev_id,
                    user_id: user_id.clone(),
                    public_key_x25519: [idx + 1; 32],
                    public_key_mlkem768: None,
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: t0 + TimeDelta::seconds(i64::from(idx)),
                    revoked_at: None,
                })
                .await
                .unwrap();
        }

        // At quota, even a duplicate or foreign device_id hits DEVICE_QUOTA_EXCEEDED first
        // so callers at quota cannot probe foreign device_id existence.
        let dup_at_quota = store
            .register_device_key(DevicePublicKeyRecord {
                device_id: DeviceId::new("dev_quota_00").unwrap(),
                user_id: user_id.clone(),
                public_key_x25519: [99u8; 32],
                public_key_mlkem768: None,
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: t0 + TimeDelta::seconds(10),
                revoked_at: None,
            })
            .await;
        assert!(matches!(
            dup_at_quota,
            Err(ServerError::Conflict {
                code: "DEVICE_QUOTA_EXCEEDED",
                ..
            })
        ));

        // 6th distinct device hits DEVICE_QUOTA_EXCEEDED.
        let over_quota = store
            .register_device_key(DevicePublicKeyRecord {
                device_id: DeviceId::new("dev_quota_05").unwrap(),
                user_id: user_id.clone(),
                public_key_x25519: [6u8; 32],
                public_key_mlkem768: None,
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: t0 + TimeDelta::seconds(10),
                revoked_at: None,
            })
            .await;
        assert!(matches!(
            over_quota,
            Err(ServerError::Conflict {
                code: "DEVICE_QUOTA_EXCEEDED",
                ..
            })
        ));

        // Below quota, a second user attempting to register user_id's device_id gets the
        // exact same uniform DEVICE_ID_CONFLICT error as a same-user duplicate.
        let other_user = UserId::new("usr_dev_quota_other").unwrap();
        let foreign_dup = store
            .register_device_key(DevicePublicKeyRecord {
                device_id: DeviceId::new("dev_quota_00").unwrap(),
                user_id: other_user,
                public_key_x25519: [88u8; 32],
                public_key_mlkem768: None,
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: t0 + TimeDelta::seconds(10),
                revoked_at: None,
            })
            .await;
        assert!(matches!(
            foreign_dup,
            Err(ServerError::Conflict {
                code: "DEVICE_ID_CONFLICT",
                ref message,
            }) if message == "device_id is already registered"
        ));

        // Revoke device 01 and verify active_only pagination skips it cleanly.
        store
            .revoke_device_key(&DeviceId::new("dev_quota_01").unwrap(), t0)
            .await
            .unwrap();

        let p1 = store
            .list_user_devices_paginated(&user_id, false, 2, 0)
            .await
            .unwrap();
        assert_eq!(p1.devices.len(), 2);
        assert!(p1.has_more);
        assert_eq!(p1.next_offset, Some(2));

        let p2 = store
            .list_user_devices_paginated(&user_id, false, 2, 2)
            .await
            .unwrap();
        assert_eq!(p2.devices.len(), 2);
        assert!(p2.has_more);
        assert_eq!(p2.next_offset, Some(4));

        let p3 = store
            .list_user_devices_paginated(&user_id, false, 2, 4)
            .await
            .unwrap();
        assert_eq!(p3.devices.len(), 1);
        assert!(!p3.has_more);
        assert_eq!(p3.next_offset, None);

        let active_page = store
            .list_user_devices_paginated(&user_id, true, 10, 0)
            .await
            .unwrap();
        assert_eq!(active_page.devices.len(), 4);
        assert!(!active_page.has_more);
        assert!(
            active_page
                .devices
                .iter()
                .all(|d| d.device_id.as_str() != "dev_quota_01")
        );
    }

    #[tokio::test]
    async fn in_memory_policy_store_rejects_manifest_targeted_abac_rules() {
        let store = InMemoryPolicyStore::new();
        let ws = WorkspaceId::new("ws_manifest_abac_store").unwrap();
        let admin = UserId::new("user_admin_store").unwrap();
        let now = Utc::now();

        let valid_rule = AbacRule {
            rule_id: Uuid::new_v4(),
            workspace_id: ws.clone(),
            resource_id: None,
            effect: AbacEffect::Allow,
            priority: 10,
            condition: AbacCondition::Always,
            capabilities: None,
            enabled: true,
            created_by: admin.clone(),
            created_at: now,
            updated_at: now,
        };
        store.create_abac_rule(valid_rule.clone()).await.unwrap();

        for manifest_id in [
            WORKSPACE_MANIFEST_RESOURCE_ID,
            LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
        ] {
            let bad_create = AbacRule {
                rule_id: Uuid::new_v4(),
                workspace_id: ws.clone(),
                resource_id: Some(ResourceId::new(manifest_id).unwrap()),
                effect: AbacEffect::Deny,
                priority: 50,
                condition: AbacCondition::Always,
                capabilities: None,
                enabled: true,
                created_by: admin.clone(),
                created_at: now,
                updated_at: now,
            };
            assert!(matches!(
                store.create_abac_rule(bad_create.clone()).await,
                Err(ServerError::BadRequest {
                    code: "RESERVED_MANIFEST_RESOURCE_ID",
                    ..
                })
            ));

            // Attempting to retarget existing valid rule onto a manifest ID fails closed.
            let mut bad_update = valid_rule.clone();
            bad_update.resource_id = Some(ResourceId::new(manifest_id).unwrap());
            assert!(matches!(
                store.update_abac_rule(bad_update).await,
                Err(ServerError::BadRequest {
                    code: "RESERVED_MANIFEST_RESOURCE_ID",
                    ..
                })
            ));

            // Replacing workspace rules with a batch containing a manifest rule fails atomically.
            let replacement_valid = AbacRule {
                rule_id: Uuid::new_v4(),
                workspace_id: ws.clone(),
                resource_id: None,
                effect: AbacEffect::Allow,
                priority: 5,
                condition: AbacCondition::Always,
                capabilities: None,
                enabled: true,
                created_by: admin.clone(),
                created_at: now,
                updated_at: now,
            };
            assert!(matches!(
                store
                    .replace_workspace_abac_rules(&ws, vec![replacement_valid, bad_create])
                    .await,
                Err(ServerError::BadRequest {
                    code: "RESERVED_MANIFEST_RESOURCE_ID",
                    ..
                })
            ));

            // Original valid rule remains untouched.
            let current = store.list_abac_rules(&ws, true).await.unwrap();
            assert_eq!(current.len(), 1);
            assert_eq!(current[0].rule_id, valid_rule.rule_id);
            assert_eq!(current[0].resource_id, None);
        }
    }

    #[test]
    fn migration_0009_defines_epoch_posture_covering_index_and_lock_key_is_64bit_domain_separated()
    {
        let statements = split_sql_statements(MIGRATION_0009_SQL);
        assert_eq!(statements.len(), 1);
        let sql_lower = MIGRATION_0009_SQL.to_ascii_lowercase();
        assert!(sql_lower.contains("idx_wrapped_envelopes_epoch_posture"));
        assert!(
            sql_lower.contains("on wrapped_key_envelopes (workspace_id, resource_id, key_version)")
        );
        assert!(sql_lower.contains("include (status, wrap_algorithm)"));
        assert!(!sql_lower.contains(" where "));

        let ws_a = WorkspaceId::new("ws_lock_a").unwrap();
        let ws_b = WorkspaceId::new("ws_lock_b").unwrap();
        let k_a = workspace_role_lock_key(&ws_a);
        let k_b = workspace_role_lock_key(&ws_b);
        assert_eq!(k_a, workspace_role_lock_key(&ws_a));
        assert_ne!(k_a, k_b);
        assert_ne!(k_a, MIGRATION_ADVISORY_LOCK_KEY);
        assert_ne!(k_a, ADMIN_BOOTSTRAP_ADVISORY_LOCK_KEY);
        assert_ne!(k_a, AUDIT_LOG_ADVISORY_LOCK_KEY);
        assert_ne!(k_a, EXCHANGE_SESSION_ADVISORY_LOCK_KEY);
    }
}
