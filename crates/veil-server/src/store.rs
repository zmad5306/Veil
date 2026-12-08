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
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use tokio::sync::RwLock;
use uuid::Uuid;
use veil_core::crypto::KeyWrapAlgorithm;
use veil_core::storage::BlobId;
use veil_core::{
    DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, ResourceId, UserId,
    WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId, is_workspace_manifest_resource_id,
};

use crate::audit::{
    AuditLogEntry, GENESIS_AUDIT_HASH, NewAuditEvent, truncate_to_micros, verify_audit_chain,
};
use crate::auth::{AccountRole, AccountStatus};
use crate::capability::{EphemeralExchangeSession, ExchangeSessionBinding, ExchangeSessionStore};
use crate::error::ServerError;
use crate::keys::{
    DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceRevocationResult,
    DeviceTrustPosture, HardwareIsolationPosture, KeyRotationResult, MLKEM768_CIPHERTEXT_LEN,
    MLKEM768_PUBLIC_KEY_LEN, OpaqueResourceRecord, UserKeyRevocationResult,
    WorkspaceWrappedDekRecord, WrappedEnvelopeStatus, WrappedKeyEnvelopeRecord, parse_cipher_suite,
    parse_symmetric_wrap_algorithm, parse_wrap_algorithm, validate_classification_tags,
    validate_device_record, validate_envelope_device_algorithm_compatibility,
    validate_workspace_wrapped_dek, validate_wrapped_envelope,
};
use crate::policy::{
    AbacCondition, AbacEffect, AbacRule, CapabilityConstraints, WorkspaceRole,
    WorkspaceRoleAssignment,
};
use crate::secret::{generate_opaque_token, hash_token};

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
    /// Enrollment confirmation timestamp.
    pub confirmed_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for TotpEnrollmentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollmentRecord")
            .field("user_id", &self.user_id)
            .field("encrypted_seed", &"[REDACTED]")
            .field("seed_nonce", &"[REDACTED]")
            .field("key_version", &self.key_version)
            .field("confirmed", &self.confirmed)
            .field("last_used_time_step", &self.last_used_time_step)
            .field("failed_attempts", &self.failed_attempts)
            .field("window_started_at", &self.window_started_at)
            .field("locked_until", &self.locked_until)
            .field("created_at", &self.created_at)
            .field("confirmed_at", &self.confirmed_at)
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
            .finish()
    }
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

    /// Replaces the Argon2id password hash, increments `credentials_version`, and
    /// revokes all sessions other than `keep_session_id` (plus their step-ups).
    async fn rotate_password_hash(
        &self,
        user_id: &UserId,
        new_password_hash: String,
        keep_session_id: Uuid,
        now: DateTime<Utc>,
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

    /// Persists a newly issued session record.
    async fn create_session(&self, session: SessionRecord) -> Result<(), ServerError>;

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

    /// Inserts or replaces an unconfirmed TOTP enrollment for a user.
    async fn upsert_totp_enrollment(&self, record: TotpEnrollmentRecord)
    -> Result<(), ServerError>;

    /// Loads a user's TOTP enrollment record, if any.
    async fn find_totp_enrollment(
        &self,
        user_id: &UserId,
    ) -> Result<Option<TotpEnrollmentRecord>, ServerError>;

    /// Atomically verifies the account is not locked out (`locked_until <= now`)
    /// and `last_used_time_step < time_step` (or `None`), updates
    /// `last_used_time_step`, optionally marks `confirmed = true`, and clears
    /// failed-attempt counters.
    async fn record_totp_success(
        &self,
        user_id: &UserId,
        time_step: i64,
        confirm: bool,
        now: DateTime<Utc>,
    ) -> Result<TotpCommitOutcome, ServerError>;

    /// Increments failed TOTP attempts within the rate-limit window and locks
    /// the account's TOTP verification once `max_attempts` is reached.
    async fn record_totp_failure(
        &self,
        user_id: &UserId,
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

/// Thread-safe in-memory [`IdentityStore`] implementation for deterministic tests.
#[derive(Debug, Default)]
pub struct InMemoryIdentityStore {
    state: RwLock<MemoryState>,
}

impl InMemoryIdentityStore {
    /// Creates an empty in-memory identity store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl IdentityStore for InMemoryIdentityStore {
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

    async fn rotate_password_hash(
        &self,
        user_id: &UserId,
        new_password_hash: String,
        keep_session_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(i64, u64), ServerError> {
        let mut guard = self.state.write().await;
        let account = guard
            .accounts_by_id
            .get_mut(user_id.as_str())
            .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;

        account.password_hash = new_password_hash;
        account.credentials_version += 1;
        account.updated_at = now;
        let version = account.credentials_version;

        let mut revoked_sessions = 0u64;
        for session in guard.sessions_by_id.values_mut() {
            if session.user_id == *user_id
                && session.session_id != keep_session_id
                && session.revoked_at.is_none()
            {
                session.revoked_at = Some(now);
                revoked_sessions += 1;
            }
        }
        for step_up in guard.step_ups_by_hash.values_mut() {
            if step_up.user_id == *user_id
                && step_up.session_id != keep_session_id
                && step_up.revoked_at.is_none()
            {
                step_up.revoked_at = Some(now);
            }
        }

        Ok((version, revoked_sessions))
    }

    async fn set_account_status(
        &self,
        user_id: &UserId,
        new_status: AccountStatus,
        now: DateTime<Utc>,
    ) -> Result<StatusTransitionResult, ServerError> {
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
        }

        Ok(StatusTransitionResult {
            status: new_status,
            revoked_sessions,
        })
    }

    async fn create_session(&self, session: SessionRecord) -> Result<(), ServerError> {
        let mut guard = self.state.write().await;
        guard.sessions_by_id.insert(session.session_id, session);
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
        let mut guard = self.state.write().await;
        if let Some(session) = guard.sessions_by_id.get_mut(&session_id)
            && session.revoked_at.is_none()
        {
            session.revoked_at = Some(now);
        }
        for step_up in guard.step_ups_by_hash.values_mut() {
            if step_up.session_id == session_id && step_up.revoked_at.is_none() {
                step_up.revoked_at = Some(now);
            }
        }
        Ok(())
    }

    async fn upsert_totp_enrollment(
        &self,
        record: TotpEnrollmentRecord,
    ) -> Result<(), ServerError> {
        let mut guard = self.state.write().await;
        guard
            .totp_by_user
            .insert(record.user_id.as_str().to_owned(), record);
        Ok(())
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
        time_step: i64,
        confirm: bool,
        now: DateTime<Utc>,
    ) -> Result<TotpCommitOutcome, ServerError> {
        let mut guard = self.state.write().await;
        let record = guard
            .totp_by_user
            .get_mut(user_id.as_str())
            .ok_or(ServerError::TotpEnrollmentRequired)?;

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
        if confirm {
            record.confirmed = true;
            if record.confirmed_at.is_none() {
                record.confirmed_at = Some(now);
            }
        }
        record.failed_attempts = 0;
        record.window_started_at = None;
        record.locked_until = None;
        Ok(TotpCommitOutcome::Accepted)
    }

    async fn record_totp_failure(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
        max_attempts: u32,
        window_secs: i64,
    ) -> Result<TotpRateLimitState, ServerError> {
        let mut guard = self.state.write().await;
        let record = guard
            .totp_by_user
            .get_mut(user_id.as_str())
            .ok_or(ServerError::TotpEnrollmentRequired)?;

        let outcome = apply_rate_limit_failure(record, now, max_attempts, window_secs);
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
];

/// Fixed PostgreSQL advisory transaction lock key serializing startup migrations
/// across concurrent `veil-server` replicas.
const MIGRATION_ADVISORY_LOCK_KEY: i64 = 7_423_891_001;

/// Fixed PostgreSQL advisory transaction lock key serializing initial admin bootstrap.
const ADMIN_BOOTSTRAP_ADVISORY_LOCK_KEY: i64 = 7_423_891_002;

/// Fixed PostgreSQL advisory transaction lock key serializing tamper-evident audit chain appends.
const AUDIT_LOG_ADVISORY_LOCK_KEY: i64 = 7_423_891_003;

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
        confirmed_at: row
            .try_get("confirmed_at")
            .map_err(|e| map_sqlx_err("read totp.confirmed_at", &e))?,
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

    async fn rotate_password_hash(
        &self,
        user_id: &UserId,
        new_password_hash: String,
        keep_session_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(i64, u64), ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin rotate_password_hash tx", &err))?;

        let row = sqlx::query(
            "UPDATE accounts \
             SET password_hash = $2, credentials_version = credentials_version + 1, updated_at = $3 \
             WHERE user_id = $1 \
             RETURNING credentials_version",
        )
        .bind(user_id.as_str())
        .bind(&new_password_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("update password_hash", &err))?
        .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;

        let version: i64 = row
            .try_get("credentials_version")
            .map_err(|err| map_sqlx_err("read credentials_version", &err))?;

        let revoked_sessions = sqlx::query(
            "UPDATE sessions SET revoked_at = $3 \
             WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL",
        )
        .bind(user_id.as_str())
        .bind(keep_session_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke other sessions", &err))?
        .rows_affected();

        sqlx::query(
            "UPDATE step_up_assertions SET revoked_at = $3 \
             WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL",
        )
        .bind(user_id.as_str())
        .bind(keep_session_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("revoke other step_up_assertions", &err))?;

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
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit set_account_status tx", &err))?;

        Ok(StatusTransitionResult {
            status: new_status,
            revoked_sessions,
        })
    }

    async fn create_session(&self, session: SessionRecord) -> Result<(), ServerError> {
        sqlx::query(
            "INSERT INTO sessions \
             (session_id, user_id, access_token_hash, refresh_token_hash, access_expires_at, \
              refresh_expires_at, revoked_at, created_at, last_refreshed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(session.session_id)
        .bind(session.user_id.as_str())
        .bind(session.access_token_hash.as_slice())
        .bind(session.refresh_token_hash.as_slice())
        .bind(session.access_expires_at)
        .bind(session.refresh_expires_at)
        .bind(session.revoked_at)
        .bind(session.created_at)
        .bind(session.last_refreshed_at)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("create_session", &err))?;
        Ok(())
    }

    async fn find_session_by_access_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT session_id, user_id, access_token_hash, refresh_token_hash, \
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
            "SELECT session_id, user_id, access_token_hash, refresh_token_hash, \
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
               AND revoked_at IS NULL",
        )
        .bind(rotation.session_id)
        .bind(rotation.expected_refresh_hash.as_slice())
        .bind(rotation.new_access_hash.as_slice())
        .bind(rotation.new_refresh_hash.as_slice())
        .bind(rotation.new_access_expires_at)
        .bind(rotation.new_refresh_expires_at)
        .bind(rotation.now)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("rotate_session_tokens", &err))?
        .rows_affected();

        if affected == 0 {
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

        sqlx::query(
            "UPDATE sessions SET revoked_at = $2 WHERE session_id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(now)
        .execute(&mut *tx)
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

        tx.commit()
            .await
            .map_err(|err| map_sqlx_err("commit revoke_session tx", &err))?;
        Ok(())
    }

    async fn upsert_totp_enrollment(
        &self,
        record: TotpEnrollmentRecord,
    ) -> Result<(), ServerError> {
        sqlx::query(
            "INSERT INTO totp_enrollments \
             (user_id, encrypted_seed, seed_nonce, key_version, confirmed, last_used_time_step, \
              failed_attempts, window_started_at, locked_until, created_at, confirmed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (user_id) DO UPDATE SET \
               encrypted_seed = EXCLUDED.encrypted_seed, \
               seed_nonce = EXCLUDED.seed_nonce, \
               key_version = EXCLUDED.key_version, \
               confirmed = EXCLUDED.confirmed, \
               last_used_time_step = EXCLUDED.last_used_time_step, \
               failed_attempts = EXCLUDED.failed_attempts, \
               window_started_at = EXCLUDED.window_started_at, \
               locked_until = EXCLUDED.locked_until, \
               created_at = EXCLUDED.created_at, \
               confirmed_at = EXCLUDED.confirmed_at",
        )
        .bind(record.user_id.as_str())
        .bind(&record.encrypted_seed)
        .bind(record.seed_nonce.as_slice())
        .bind(record.key_version)
        .bind(record.confirmed)
        .bind(record.last_used_time_step)
        .bind(record.failed_attempts)
        .bind(record.window_started_at)
        .bind(record.locked_until)
        .bind(record.created_at)
        .bind(record.confirmed_at)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("upsert_totp_enrollment", &err))?;
        Ok(())
    }

    async fn find_totp_enrollment(
        &self,
        user_id: &UserId,
    ) -> Result<Option<TotpEnrollmentRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT user_id, encrypted_seed, seed_nonce, key_version, confirmed, \
             last_used_time_step, failed_attempts, window_started_at, locked_until, \
             created_at, confirmed_at \
             FROM totp_enrollments WHERE user_id = $1",
        )
        .bind(user_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("find_totp_enrollment", &err))?;

        row.as_ref().map(parse_totp_row).transpose()
    }

    async fn record_totp_success(
        &self,
        user_id: &UserId,
        time_step: i64,
        confirm: bool,
        now: DateTime<Utc>,
    ) -> Result<TotpCommitOutcome, ServerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_err("begin record_totp_success tx", &err))?;

        let row = sqlx::query(
            "SELECT last_used_time_step, locked_until \
             FROM totp_enrollments WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock totp enrollment for success", &err))?
        .ok_or(ServerError::TotpEnrollmentRequired)?;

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
                 failed_attempts = 0, \
                 window_started_at = NULL, \
                 locked_until = NULL \
             WHERE user_id = $1 \
               AND (locked_until IS NULL OR locked_until <= $4) \
               AND (last_used_time_step IS NULL OR last_used_time_step < $2)",
        )
        .bind(user_id.as_str())
        .bind(time_step)
        .bind(confirm)
        .bind(now)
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
            Ok(TotpCommitOutcome::ReplayDetected)
        }
    }

    async fn record_totp_failure(
        &self,
        user_id: &UserId,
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
            "SELECT user_id, encrypted_seed, seed_nonce, key_version, confirmed, \
             last_used_time_step, failed_attempts, window_started_at, locked_until, \
             created_at, confirmed_at \
             FROM totp_enrollments WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("lock totp enrollment", &err))?
        .ok_or(ServerError::TotpEnrollmentRequired)?;

        let mut record = parse_totp_row(&row)?;
        let outcome = apply_rate_limit_failure(&mut record, now, max_attempts, window_secs);

        sqlx::query(
            "UPDATE totp_enrollments \
             SET failed_attempts = $2, window_started_at = $3, locked_until = $4 \
             WHERE user_id = $1",
        )
        .bind(user_id.as_str())
        .bind(record.failed_attempts)
        .bind(record.window_started_at)
        .bind(record.locked_until)
        .execute(&mut *tx)
        .await
        .map_err(|err| map_sqlx_err("update totp rate limit state", &err))?;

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
#[async_trait]
pub trait PolicyStore: Send + Sync + fmt::Debug {
    /// Assigns or updates an RBAC role binding (clearing any prior `revoked_at`).
    async fn upsert_role_assignment(
        &self,
        assignment: WorkspaceRoleAssignment,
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
    #[allow(clippy::too_many_arguments)]
    async fn rotate_resource_keys(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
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

    /// Atomically creates a new opaque resource and persists its initial batch
    /// of client-wrapped key envelopes for active recipient devices.
    async fn create_resource_with_envelopes(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<(OpaqueResourceRecord, Vec<WrappedKeyEnvelopeRecord>), ServerError>;

    /// Atomically persists a batch of client-wrapped key envelopes for an existing
    /// resource (e.g. sharing with additional authorized recipient devices).
    async fn store_wrapped_envelopes_batch(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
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

    /// Returns the workspace's active manifest `WKEK` version (`current_key_version` of
    /// `res_workspace_manifest` or `__workspace_manifest__`), or `None` if uninitialized.
    async fn find_workspace_current_wk_version(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<u32>, ServerError>;

    /// Atomically creates a new opaque resource and persists its single `O(1)`
    /// `WKEK -> DEK` wrapped key after verifying `wrapped_dek.wk_version` matches the
    /// workspace's active manifest `wk_version` fail-closed.
    ///
    /// When `require_pq_hybrid_wkek` is `true`, additionally verifies atomically that the
    /// workspace manifest at `wrapped_dek.wk_version` has zero active classical (`x25519-*`)
    /// WKEK envelopes, failing closed with `400 PQ_HYBRID_KEM_REQUIRED` otherwise.
    async fn create_resource_with_workspace_wrapped_dek(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError>;

    /// Atomically rotates an existing resource to `new_key_version` with a fresh `O(1)`
    /// `WKEK -> DEK` wrapped key (optionally enforcing `require_existing_team_pool`,
    /// `require_pq_hybrid_wkek`, and `expected_current_key_version` inside the locked
    /// transaction, verifying `new_wrapped_dek.wk_version == active_wk_version`, and revoking
    /// all prior active per-device envelopes AND prior `workspace_wrapped_deks`).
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
}

/// Thread-safe in-memory [`PolicyStore`] for deterministic unit & integration tests.
#[derive(Debug, Default)]
pub struct InMemoryPolicyStore {
    state: RwLock<MemoryPolicyState>,
}

impl InMemoryPolicyStore {
    /// Creates an empty in-memory policy store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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

#[async_trait]
impl PolicyStore for InMemoryPolicyStore {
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
        Ok(assignment)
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
            for binding in guard.roles.values_mut() {
                if binding.workspace_id == *workspace_id
                    && binding.user_id == *user_id
                    && binding.revoked_at.is_none()
                {
                    binding.revoked_at = Some(now);
                    revoked_any = true;
                }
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
            return Ok(true);
        }
        Ok(false)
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
}

/// Thread-safe in-memory [`KeyVaultStore`] enforcing identical uniqueness,
/// version monotonicity, and cascade-revocation invariants as PostgreSQL.
#[derive(Debug, Default)]
pub struct InMemoryKeyVaultStore {
    state: RwLock<MemoryKeyVaultState>,
}

impl InMemoryKeyVaultStore {
    /// Creates an empty in-memory key vault store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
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

fn memory_workspace_current_wk_version(
    state: &MemoryKeyVaultState,
    workspace_id: &WorkspaceId,
) -> Option<u32> {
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
        .map(|rec| rec.current_key_version)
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
    async fn register_device_key(
        &self,
        record: DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        validate_device_record(&record)?;
        let mut guard = self.state.write().await;
        if let Some(existing) = guard.devices.get(record.device_id.as_str()) {
            if existing.user_id != record.user_id {
                return Err(ServerError::Conflict {
                    code: "DEVICE_ID_CONFLICT",
                    message: "device_id is already registered to another user".to_owned(),
                });
            }
            return Err(ServerError::Conflict {
                code: "DEVICE_ALREADY_REGISTERED",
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

        let mut revoked_envelopes = 0u64;
        for env in guard.envelopes.values_mut() {
            if env.recipient_device_id == *device_id && env.status == WrappedEnvelopeStatus::Active
            {
                env.status = WrappedEnvelopeStatus::Revoked;
                env.revoked_at = Some(now);
                revoked_envelopes += 1;
            }
        }

        Ok(DeviceRevocationResult {
            device_id: device_id.clone(),
            user_id,
            revoked_at,
            revoked_envelopes,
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
        let mut guard = self.state.write().await;
        let res_key = (
            envelope.workspace_id.as_str().to_owned(),
            envelope.resource_id.as_str().to_owned(),
        );
        let current_version = guard
            .resources
            .get(&res_key)
            .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?
            .current_key_version;

        ensure_not_team_pool_version_mem(
            &guard,
            &envelope.workspace_id,
            &envelope.resource_id,
            current_version,
        )?;
        if guard.envelopes.contains_key(&envelope.envelope_id) {
            return Err(ServerError::Conflict {
                code: "ENVELOPE_ALREADY_EXISTS",
                message: "envelope_id already exists".to_owned(),
            });
        }
        validate_envelope_for_state(&guard, &envelope, current_version)?;
        guard
            .envelopes
            .insert(envelope.envelope_id, envelope.clone());
        Ok(envelope)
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
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        let mut guard = self.state.write().await;
        let res_key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        let existing_version = guard
            .resources
            .get(&res_key)
            .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?
            .current_key_version;

        let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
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

        if new_key_version <= existing_version {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_ROLLBACK",
                message: format!(
                    "rotation target key_version {new_key_version} must be strictly greater than current version {existing_version}"
                ),
            });
        }
        if is_manifest && new_key_version != existing_version.saturating_add(1) {
            return Err(ServerError::Conflict {
                code: "INVALID_WK_VERSION_STEP",
                message: format!(
                    "workspace manifest WKEK rotation must increment strictly by 1 (expected {}, got {new_key_version})",
                    existing_version.saturating_add(1)
                ),
            });
        }

        // Validate every incoming envelope before mutating state (all-or-nothing atomicity).
        let mut seen_devices = std::collections::HashSet::new();
        let mut seen_ids = std::collections::HashSet::new();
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
            if !seen_ids.insert(env.envelope_id) || guard.envelopes.contains_key(&env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_envelope_for_state(&guard, env, new_key_version)?;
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

        // Cross-mode supersession: revoke any prior active workspace_wrapped_dek rows too.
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

        let updated_resource = {
            let res = guard
                .resources
                .get_mut(&res_key)
                .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;
            res.current_blob_id = new_blob_id;
            res.current_key_version = new_key_version;
            res.updated_at = now;
            res.clone()
        };

        Ok(KeyRotationResult {
            resource: updated_resource,
            revoked_previous_envelopes,
            stored_new_envelopes,
            revoked_previous_workspace_wrapped_deks,
            workspace_wrapped_dek: None,
        })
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

    async fn create_resource_with_envelopes(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<(OpaqueResourceRecord, Vec<WrappedKeyEnvelopeRecord>), ServerError> {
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

        let mut seen_devices = std::collections::HashSet::new();
        let mut seen_ids = std::collections::HashSet::new();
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
            if !seen_ids.insert(env.envelope_id) || guard.envelopes.contains_key(&env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_envelope_for_state(&guard, env, resource.current_key_version)?;
        }

        guard.resources.insert(res_key, resource.clone());
        for env in &envelopes {
            guard.envelopes.insert(env.envelope_id, env.clone());
        }
        Ok((resource, envelopes))
    }

    async fn store_wrapped_envelopes_batch(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        if envelopes.is_empty() {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: "at least one wrapped key envelope is required".to_owned(),
            });
        }

        let mut guard = self.state.write().await;
        let res_key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        let current_version = guard
            .resources
            .get(&res_key)
            .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?
            .current_key_version;

        ensure_not_team_pool_version_mem(&guard, workspace_id, resource_id, current_version)?;

        let mut seen_devices = std::collections::HashSet::new();
        let mut seen_ids = std::collections::HashSet::new();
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
            if !seen_ids.insert(env.envelope_id) || guard.envelopes.contains_key(&env.envelope_id) {
                return Err(ServerError::Conflict {
                    code: "ENVELOPE_ALREADY_EXISTS",
                    message: "envelope_id already exists".to_owned(),
                });
            }
            validate_envelope_for_state(&guard, env, current_version)?;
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
            if dev.user_id == *user_id && dev.status == DeviceKeyStatus::Active {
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
        Ok(UserKeyRevocationResult {
            revoked_devices,
            revoked_envelopes,
        })
    }

    async fn find_workspace_current_wk_version(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<u32>, ServerError> {
        let guard = self.state.read().await;
        Ok(memory_workspace_current_wk_version(&guard, workspace_id))
    }

    async fn create_resource_with_workspace_wrapped_dek(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        validate_classification_tags(&resource.classification_tags)?;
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

        let mut guard = self.state.write().await;
        let active_wk = memory_workspace_current_wk_version(&guard, &resource.workspace_id);
        validate_wk_version_against_manifest(active_wk, wrapped_dek.wk_version)?;
        if require_pq_hybrid_wkek {
            let has_active_classical_wkek = guard.envelopes.values().any(|env| {
                env.workspace_id == resource.workspace_id
                    && is_workspace_manifest_resource_id(env.resource_id.as_str())
                    && env.key_version == wrapped_dek.wk_version
                    && env.status == WrappedEnvelopeStatus::Active
                    && !env.wrap_algorithm.is_hybrid()
            });
            if has_active_classical_wkek {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: format!(
                        "workspace `{}` WKEK v{} still has active classical key envelopes; rotate the workspace key (`veil workspace rotate-wkek`) to Post-Quantum Hybrid `x25519-mlkem768` before writing team-pool documents",
                        resource.workspace_id, wrapped_dek.wk_version
                    ),
                });
            }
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

        guard.resources.insert(res_key, resource.clone());
        guard
            .workspace_wrapped_deks
            .insert(wrapped_dek.wrapped_dek_id, wrapped_dek.clone());
        Ok((resource, wrapped_dek))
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
        new_wrapped_dek: WorkspaceWrappedDekRecord,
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

        let mut guard = self.state.write().await;
        let res_key = (
            workspace_id.as_str().to_owned(),
            resource_id.as_str().to_owned(),
        );
        let existing_version = guard
            .resources
            .get(&res_key)
            .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?
            .current_key_version;

        // Enforce `require_existing_team_pool` strictly inside the lock BEFORE `wk_version`
        // validation or any mutation so an Editor can never convert a restricted resource
        // (including one concurrently restricted by an Owner/Admin) into team-pool mode.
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

        let active_wk = memory_workspace_current_wk_version(&guard, workspace_id);
        validate_wk_version_against_manifest(active_wk, new_wrapped_dek.wk_version)?;
        if require_pq_hybrid_wkek {
            let has_active_classical_wkek = guard.envelopes.values().any(|env| {
                env.workspace_id == *workspace_id
                    && is_workspace_manifest_resource_id(env.resource_id.as_str())
                    && env.key_version == new_wrapped_dek.wk_version
                    && env.status == WrappedEnvelopeStatus::Active
                    && !env.wrap_algorithm.is_hybrid()
            });
            if has_active_classical_wkek {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: format!(
                        "workspace `{workspace_id}` WKEK v{} still has active classical key envelopes; rotate the workspace key (`veil workspace rotate-wkek`) to Post-Quantum Hybrid `x25519-mlkem768` before writing team-pool documents",
                        new_wrapped_dek.wk_version
                    ),
                });
            }
        }

        if new_key_version <= existing_version {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_ROLLBACK",
                message: format!(
                    "rotation target key_version {new_key_version} must be strictly greater than current version {existing_version}"
                ),
            });
        }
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
}

/// Thread-safe in-memory [`AuditStore`] maintaining a tamper-evident SHA-256 chain.
#[derive(Debug, Default)]
pub struct InMemoryAuditStore {
    entries: RwLock<Vec<AuditLogEntry>>,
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
        let mut guard = self.entries.write().await;
        let (next_seq, prev_hash) = guard.last().map_or((1_i64, GENESIS_AUDIT_HASH), |last| {
            (last.seq + 1, last.entry_hash)
        });
        let entry = AuditLogEntry::from_event(next_seq, prev_hash, event);
        guard.push(entry.clone());
        Ok(entry)
    }

    async fn list_audit_entries(
        &self,
        workspace_id: Option<&WorkspaceId>,
    ) -> Result<Vec<AuditLogEntry>, ServerError> {
        let guard = self.entries.read().await;
        Ok(guard
            .iter()
            .filter(|e| {
                workspace_id.is_none_or(|ws| e.workspace_id.as_deref() == Some(ws.as_str()))
            })
            .cloned()
            .collect())
    }

    async fn verify_chain(&self) -> Result<u64, ServerError> {
        let guard = self.entries.read().await;
        verify_audit_chain(&guard).map_err(|violation| {
            ServerError::Internal(format!("audit chain violation: {violation}"))
        })?;
        Ok(u64::try_from(guard.len()).unwrap_or(u64::MAX))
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
}

impl PostgresKeyVaultStore {
    /// Wraps an existing `sqlx::PgPool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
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

    Ok(OpaqueResourceRecord {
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
    })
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

#[async_trait]
impl PolicyStore for PostgresPolicyStore {
    async fn upsert_role_assignment(
        &self,
        assignment: WorkspaceRoleAssignment,
    ) -> Result<WorkspaceRoleAssignment, ServerError> {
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
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("upsert_role_assignment", &e))?;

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
        let affected = if resource_id.is_none() {
            sqlx::query(
                "UPDATE workspace_roles SET revoked_at = $3 \
                 WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL",
            )
            .bind(workspace_id.as_str())
            .bind(user_id.as_str())
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_err("revoke_role_assignment", &e))?
            .rows_affected()
        } else {
            let resource_sentinel = role_scope_sentinel(resource_id);
            sqlx::query(
                "UPDATE workspace_roles SET revoked_at = $4 \
                 WHERE workspace_id = $1 AND resource_id = $2 AND user_id = $3 AND revoked_at IS NULL",
            )
            .bind(workspace_id.as_str())
            .bind(&resource_sentinel)
            .bind(user_id.as_str())
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_err("revoke_role_assignment", &e))?
            .rows_affected()
        };

        Ok(affected > 0)
    }

    async fn revoke_workspace_level_role_only(
        &self,
        workspace_id: &WorkspaceId,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError> {
        let resource_sentinel = role_scope_sentinel(None);
        let affected = sqlx::query(
            "UPDATE workspace_roles SET revoked_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 AND user_id = $3 AND revoked_at IS NULL",
        )
        .bind(workspace_id.as_str())
        .bind(&resource_sentinel)
        .bind(user_id.as_str())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("revoke_workspace_level_role_only", &e))?
        .rows_affected();

        Ok(affected > 0)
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

async fn pg_lock_workspace_manifest_wk_version_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: &WorkspaceId,
) -> Result<Option<u32>, ServerError> {
    let row = sqlx::query(
        "SELECT current_key_version FROM opaque_resources \
         WHERE workspace_id = $1 AND resource_id IN ($2, $3) \
         ORDER BY CASE WHEN resource_id = $2 THEN 0 ELSE 1 END \
         LIMIT 1 FOR SHARE",
    )
    .bind(workspace_id.as_str())
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err("lock workspace manifest wk_version", &e))?;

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
        record: DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        validate_device_record(&record)?;
        let inserted = sqlx::query(
            "INSERT INTO device_public_keys \
             (device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (device_id) DO NOTHING \
             RETURNING device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at",
        )
        .bind(record.device_id.as_str())
        .bind(record.user_id.as_str())
        .bind(record.public_key_x25519.as_slice())
        .bind(record.public_key_mlkem768.as_deref())
        .bind(record.algorithm.as_db_str())
        .bind(record.trust_posture.as_db_str())
        .bind(record.hardware_isolation_posture.as_db_str())
        .bind(record.label.as_deref())
        .bind(record.status.as_db_str())
        .bind(record.enrolled_at)
        .bind(record.revoked_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("insert device_public_keys", &e))?;

        if let Some(row) = inserted {
            return parse_device_key_row(&row);
        }

        // Conflict detected atomically via ON CONFLICT DO NOTHING; inspect existing owner
        // to return deterministic 409 Conflict instead of racing with unique_violation.
        let existing_owner: Option<String> =
            sqlx::query("SELECT user_id FROM device_public_keys WHERE device_id = $1")
                .bind(record.device_id.as_str())
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_sqlx_err("lookup conflicting device owner", &e))?
                .map(|row| {
                    row.try_get("user_id")
                        .map_err(|e| map_sqlx_err("read conflicting device owner", &e))
                })
                .transpose()?;

        if let Some(owner) = existing_owner
            && owner != record.user_id.as_str()
        {
            return Err(ServerError::Conflict {
                code: "DEVICE_ID_CONFLICT",
                message: "device_id is already registered to another user".to_owned(),
            });
        }
        Err(ServerError::Conflict {
            code: "DEVICE_ALREADY_REGISTERED",
            message: "device_id is already registered".to_owned(),
        })
    }

    async fn find_device_key(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<DevicePublicKeyRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, \
                    trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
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
            "SELECT device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, \
                    trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at \
             FROM device_public_keys WHERE user_id = $1 \
             ORDER BY enrolled_at ASC, device_id ASC",
        )
        .bind(user_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_err("list_user_devices", &e))?;

        rows.iter().map(parse_device_key_row).collect()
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
             RETURNING device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, \
                       trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at",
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
             RETURNING device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, \
                       trust_posture, hardware_isolation_posture, label, status, enrolled_at, revoked_at",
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
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin revoke_device_key tx", &e))?;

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

        let revoked_at = if DeviceKeyStatus::from_db_str(&raw_status)? == DeviceKeyStatus::Revoked {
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

        let revoked_envelopes = sqlx::query(
            "UPDATE wrapped_key_envelopes SET status = 'revoked', revoked_at = $2 \
             WHERE recipient_device_id = $1 AND status = 'active'",
        )
        .bind(device_id.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("cascade-revoke device envelopes", &e))?
        .rows_affected();

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit revoke_device_key tx", &e))?;

        Ok(DeviceRevocationResult {
            device_id: device_id.clone(),
            user_id: UserId::new(raw_user)?,
            revoked_at,
            revoked_envelopes,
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
        let tags_json = serde_json::to_string(&resource.classification_tags)
            .map_err(|e| ServerError::Internal(format!("serialize classification tags: {e}")))?;
        let ver_i32 = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;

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

        let row = sqlx::query(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8) \
             RETURNING workspace_id, resource_id, current_blob_id, current_key_version, \
                       classification_tags_json::text AS classification_tags_json, \
                       created_by, created_at, updated_at",
        )
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.current_blob_id.as_str())
        .bind(ver_i32)
        .bind(&tags_json)
        .bind(resource.created_by.as_str())
        .bind(resource.created_at)
        .bind(resource.updated_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| map_opaque_resource_insert_err("create_opaque_resource", &err))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit create_opaque_resource tx", &e))?;

        parse_opaque_resource_row(&row)
    }

    async fn find_opaque_resource(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<Option<OpaqueResourceRecord>, ServerError> {
        let row = sqlx::query(
            "SELECT workspace_id, resource_id, current_blob_id, current_key_version, \
                    classification_tags_json::text AS classification_tags_json, \
                    created_by, created_at, updated_at \
             FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2",
        )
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

        let row = sqlx::query(
            "UPDATE opaque_resources \
             SET current_blob_id = $3, current_key_version = $4, \
                 classification_tags_json = $5::jsonb, updated_at = $6 \
             WHERE workspace_id = $1 AND resource_id = $2 \
             RETURNING workspace_id, resource_id, current_blob_id, current_key_version, \
                       classification_tags_json::text AS classification_tags_json, \
                       created_by, created_at, updated_at",
        )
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
        validate_wrapped_envelope(&envelope)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin store_wrapped_envelope tx", &e))?;

        let res_row = sqlx::query(
            "SELECT current_key_version FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR SHARE",
        )
        .bind(envelope.workspace_id.as_str())
        .bind(envelope.resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("check opaque_resource for envelope", &e))?
        .ok_or_else(|| ServerError::NotFound("opaque resource not found".to_owned()))?;

        let current_ver = pg_i32_to_u32(
            res_row
                .try_get("current_key_version")
                .map_err(|e| map_sqlx_err("read resource current_key_version", &e))?,
            "current_key_version",
        )?;
        pg_ensure_not_team_pool_version_tx(
            &mut tx,
            &envelope.workspace_id,
            &envelope.resource_id,
            current_ver,
        )
        .await?;

        if envelope.key_version < current_ver {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_ROLLBACK",
                message: format!(
                    "envelope key_version {} is older than current resource key_version {current_ver}",
                    envelope.key_version
                ),
            });
        }
        if envelope.key_version > current_ver {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_MISMATCH",
                message: format!(
                    "envelope key_version {} does not match current resource key_version {current_ver}; use rotate_resource_keys to advance versions",
                    envelope.key_version
                ),
            });
        }

        pg_verify_active_device_tx(
            &mut tx,
            &envelope.recipient_user_id,
            &envelope.recipient_device_id,
            envelope.wrap_algorithm,
        )
        .await?;

        let stored = pg_insert_envelope_tx(&mut tx, &envelope).await?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit store_wrapped_envelope tx", &e))?;
        Ok(stored)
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
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        let ver_i32 = u32_to_pg_i32(new_key_version, "new_key_version")?;
        let mut seen_devices = std::collections::HashSet::new();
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
            validate_wrapped_envelope(env)?;
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin rotate_resource_keys tx", &e))?;

        let res_row = sqlx::query(
            "SELECT current_key_version FROM opaque_resources \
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
        let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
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
        if new_key_version <= current_ver {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_ROLLBACK",
                message: format!(
                    "rotation target key_version {new_key_version} must be strictly greater than current version {current_ver}"
                ),
            });
        }
        if is_manifest && new_key_version != current_ver.saturating_add(1) {
            return Err(ServerError::Conflict {
                code: "INVALID_WK_VERSION_STEP",
                message: format!(
                    "workspace manifest WKEK rotation must increment strictly by 1 (expected {}, got {new_key_version})",
                    current_ver.saturating_add(1)
                ),
            });
        }

        let revoked_previous_envelopes = sqlx::query(
            "UPDATE wrapped_key_envelopes SET status = 'revoked', revoked_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 AND key_version < $3 AND status = 'active'",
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

        for env in &new_envelopes {
            pg_verify_active_device_tx(
                &mut tx,
                &env.recipient_user_id,
                &env.recipient_device_id,
                env.wrap_algorithm,
            )
            .await?;
            let _ = pg_insert_envelope_tx(&mut tx, env).await?;
        }

        let updated_row = sqlx::query(
            "UPDATE opaque_resources \
             SET current_blob_id = $3, current_key_version = $4, updated_at = $5 \
             WHERE workspace_id = $1 AND resource_id = $2 \
             RETURNING workspace_id, resource_id, current_blob_id, current_key_version, \
                       classification_tags_json::text AS classification_tags_json, \
                       created_by, created_at, updated_at",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(new_blob_id.as_str())
        .bind(ver_i32)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("advance opaque_resource key_version", &e))?;

        let stored_new_envelopes = u64::try_from(new_envelopes.len()).unwrap_or(u64::MAX);
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit rotate_resource_keys tx", &e))?;

        Ok(KeyRotationResult {
            resource: parse_opaque_resource_row(&updated_row)?,
            revoked_previous_envelopes,
            stored_new_envelopes,
            revoked_previous_workspace_wrapped_deks,
            workspace_wrapped_dek: None,
        })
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

    async fn create_resource_with_envelopes(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<(OpaqueResourceRecord, Vec<WrappedKeyEnvelopeRecord>), ServerError> {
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
        let mut seen_devices = std::collections::HashSet::new();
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
            validate_wrapped_envelope(env)?;
        }

        let tags_json = serde_json::to_string(&resource.classification_tags)
            .map_err(|e| ServerError::Internal(format!("serialize classification tags: {e}")))?;
        let ver_i32 = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin create_resource_with_envelopes tx", &e))?;

        pg_ensure_no_conflicting_manifest_alias_tx(
            &mut tx,
            &resource.workspace_id,
            &resource.resource_id,
        )
        .await?;

        let row = sqlx::query(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8) \
             RETURNING workspace_id, resource_id, current_blob_id, current_key_version, \
                       classification_tags_json::text AS classification_tags_json, \
                       created_by, created_at, updated_at",
        )
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.current_blob_id.as_str())
        .bind(ver_i32)
        .bind(&tags_json)
        .bind(resource.created_by.as_str())
        .bind(resource.created_at)
        .bind(resource.updated_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| {
            map_opaque_resource_insert_err("create_resource_with_envelopes insert resource", &err)
        })?;
        let created_resource = parse_opaque_resource_row(&row)?;

        let mut persisted_envelopes = Vec::with_capacity(envelopes.len());
        for env in &envelopes {
            pg_verify_active_device_tx(
                &mut tx,
                &env.recipient_user_id,
                &env.recipient_device_id,
                env.wrap_algorithm,
            )
            .await?;
            persisted_envelopes.push(pg_insert_envelope_tx(&mut tx, env).await?);
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit create_resource_with_envelopes tx", &e))?;
        Ok((created_resource, persisted_envelopes))
    }

    async fn store_wrapped_envelopes_batch(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        if envelopes.is_empty() {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: "at least one wrapped key envelope is required".to_owned(),
            });
        }
        let mut seen_devices = std::collections::HashSet::new();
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
            validate_wrapped_envelope(env)?;
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin store_wrapped_envelopes_batch tx", &e))?;

        let res_row = sqlx::query(
            "SELECT current_key_version FROM opaque_resources \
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
        pg_ensure_not_team_pool_version_tx(&mut tx, workspace_id, resource_id, current_ver).await?;

        let mut persisted = Vec::with_capacity(envelopes.len());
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
            pg_verify_active_device_tx(
                &mut tx,
                &env.recipient_user_id,
                &env.recipient_device_id,
                env.wrap_algorithm,
            )
            .await?;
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

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin revoke_resource_envelopes tx", &e))?;

        let exists = sqlx::query(
            "SELECT 1 FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2 FOR SHARE",
        )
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
            "UPDATE wrapped_key_envelopes SET status = 'revoked', revoked_at = $6 \
             WHERE workspace_id = $1 AND resource_id = $2 \
               AND ($3::text IS NULL OR recipient_user_id = $3) \
               AND ($4::text IS NULL OR recipient_device_id = $4) \
               AND ($5::integer IS NULL OR key_version = $5) \
               AND status = 'active'",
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
            "UPDATE wrapped_key_envelopes SET status = 'revoked', revoked_at = $4 \
             WHERE recipient_user_id = $1 AND workspace_id = $2 \
               AND ($3::text IS NULL OR resource_id = $3) \
               AND status = 'active'",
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
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_err("begin revoke_all_user_keys tx", &e))?;

        let revoked_devices = sqlx::query(
            "UPDATE device_public_keys SET status = 'revoked', revoked_at = $2 \
             WHERE user_id = $1 AND status = 'active'",
        )
        .bind(user_id.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke all user devices", &e))?
        .rows_affected();

        let revoked_envelopes = sqlx::query(
            "UPDATE wrapped_key_envelopes SET status = 'revoked', revoked_at = $2 \
             WHERE recipient_user_id = $1 AND status = 'active'",
        )
        .bind(user_id.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("revoke all user envelopes", &e))?
        .rows_affected();

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit revoke_all_user_keys tx", &e))?;

        Ok(UserKeyRevocationResult {
            revoked_devices,
            revoked_envelopes,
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

    async fn create_resource_with_workspace_wrapped_dek(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        if resource.current_key_version == 0 {
            return Err(ServerError::BadRequest {
                code: "INVALID_KEY_VERSION",
                message: "current_key_version must be >= 1".to_owned(),
            });
        }
        validate_classification_tags(&resource.classification_tags)?;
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

        let tags_json = serde_json::to_string(&resource.classification_tags)
            .map_err(|e| ServerError::Internal(format!("serialize classification tags: {e}")))?;
        let ver_i32 = u32_to_pg_i32(resource.current_key_version, "current_key_version")?;

        let mut tx =
            self.pool.begin().await.map_err(|e| {
                map_sqlx_err("begin create_resource_with_workspace_wrapped_dek tx", &e)
            })?;

        // Lock manifest row FOR SHARE first (deadlock-free lock order: manifest -> target doc).
        let active_wk =
            pg_lock_workspace_manifest_wk_version_tx(&mut tx, &resource.workspace_id).await?;
        validate_wk_version_against_manifest(active_wk, wrapped_dek.wk_version)?;
        if require_pq_hybrid_wkek {
            let wk_ver_i32 = u32_to_pg_i32(wrapped_dek.wk_version, "wk_version")?;
            let has_active_classical_wkek = sqlx::query(
                "SELECT 1 FROM wrapped_key_envelopes \
                 WHERE workspace_id = $1 \
                   AND resource_id IN ($2, $3) \
                   AND key_version = $4 \
                   AND status = 'active' \
                   AND wrap_algorithm NOT LIKE 'x25519-mlkem768-%' \
                 LIMIT 1",
            )
            .bind(resource.workspace_id.as_str())
            .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(wk_ver_i32)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check active classical manifest WKEK envelopes", &e))?
            .is_some();
            if has_active_classical_wkek {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: format!(
                        "workspace `{}` WKEK v{} still has active classical key envelopes; rotate the workspace key (`veil workspace rotate-wkek`) to Post-Quantum Hybrid `x25519-mlkem768` before writing team-pool documents",
                        resource.workspace_id, wrapped_dek.wk_version
                    ),
                });
            }
        }

        let row = sqlx::query(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8) \
             RETURNING workspace_id, resource_id, current_blob_id, current_key_version, \
                       classification_tags_json::text AS classification_tags_json, \
                       created_by, created_at, updated_at",
        )
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.current_blob_id.as_str())
        .bind(ver_i32)
        .bind(&tags_json)
        .bind(resource.created_by.as_str())
        .bind(resource.created_at)
        .bind(resource.updated_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| {
            map_opaque_resource_insert_err(
                "create_resource_with_workspace_wrapped_dek insert resource",
                &err,
            )
        })?;
        let created_resource = parse_opaque_resource_row(&row)?;
        let persisted_dek = pg_insert_workspace_wrapped_dek_tx(&mut tx, &wrapped_dek).await?;

        tx.commit().await.map_err(|e| {
            map_sqlx_err("commit create_resource_with_workspace_wrapped_dek tx", &e)
        })?;
        Ok((created_resource, persisted_dek))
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
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        let ver_i32 = u32_to_pg_i32(new_key_version, "new_key_version")?;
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

        // Lock manifest row FOR SHARE first (deadlock-free lock order: manifest -> target doc),
        // deferring `wk_version` comparison until after `require_existing_team_pool` and CAS checks.
        let active_wk = pg_lock_workspace_manifest_wk_version_tx(&mut tx, workspace_id).await?;

        let res_row = sqlx::query(
            "SELECT current_key_version FROM opaque_resources \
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

        // Enforce `require_existing_team_pool` inside the FOR UPDATE transaction BEFORE
        // `wk_version` validation or any mutation so an Editor can never convert a restricted
        // resource (including one concurrently restricted by an Owner/Admin) to team-pool mode.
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

        validate_wk_version_against_manifest(active_wk, new_wrapped_dek.wk_version)?;
        if require_pq_hybrid_wkek {
            let wk_ver_i32 = u32_to_pg_i32(new_wrapped_dek.wk_version, "wk_version")?;
            let has_active_classical_wkek = sqlx::query(
                "SELECT 1 FROM wrapped_key_envelopes \
                 WHERE workspace_id = $1 \
                   AND resource_id IN ($2, $3) \
                   AND key_version = $4 \
                   AND status = 'active' \
                   AND wrap_algorithm NOT LIKE 'x25519-mlkem768-%' \
                 LIMIT 1",
            )
            .bind(workspace_id.as_str())
            .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
            .bind(wk_ver_i32)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("check active classical manifest WKEK envelopes", &e))?
            .is_some();
            if has_active_classical_wkek {
                return Err(ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: format!(
                        "workspace `{workspace_id}` WKEK v{} still has active classical key envelopes; rotate the workspace key (`veil workspace rotate-wkek`) to Post-Quantum Hybrid `x25519-mlkem768` before writing team-pool documents",
                        new_wrapped_dek.wk_version
                    ),
                });
            }
        }

        if new_key_version <= current_ver {
            return Err(ServerError::Conflict {
                code: "KEY_VERSION_ROLLBACK",
                message: format!(
                    "rotation target key_version {new_key_version} must be strictly greater than current version {current_ver}"
                ),
            });
        }

        let revoked_previous_envelopes = sqlx::query(
            "UPDATE wrapped_key_envelopes SET status = 'revoked', revoked_at = $4 \
             WHERE workspace_id = $1 AND resource_id = $2 AND key_version < $3 AND status = 'active'",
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

        let updated_row = sqlx::query(
            "UPDATE opaque_resources \
             SET current_blob_id = $3, current_key_version = $4, updated_at = $5 \
             WHERE workspace_id = $1 AND resource_id = $2 \
             RETURNING workspace_id, resource_id, current_blob_id, current_key_version, \
                       classification_tags_json::text AS classification_tags_json, \
                       created_by, created_at, updated_at",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(new_blob_id.as_str())
        .bind(ver_i32)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("advance opaque_resource key_version", &e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit rotate_resource_workspace_wrapped_dek tx", &e))?;

        Ok(KeyRotationResult {
            resource: parse_opaque_resource_row(&updated_row)?,
            revoked_previous_envelopes,
            stored_new_envelopes: 0,
            revoked_previous_workspace_wrapped_deks,
            workspace_wrapped_dek: Some(persisted_dek),
        })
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
}

#[async_trait]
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
}

// ---------------------------------------------------------------------------
// PostgreSQL Ephemeral Exchange Session Store (Multi-Replica Safe)
// ---------------------------------------------------------------------------

/// Production PostgreSQL [`ExchangeSessionStore`] storing SHA-256 hashed
/// anti-replay nonces with atomic row-locked single-use consumption across
/// horizontally scaled replicas.
#[derive(Debug, Clone)]
pub struct PostgresExchangeSessionStore {
    pool: PgPool,
}

impl PostgresExchangeSessionStore {
    /// Creates a PostgreSQL-backed [`ExchangeSessionStore`] over an existing pool.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ExchangeSessionStore for PostgresExchangeSessionStore {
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

        // Opportunistically prune expired sessions to keep the table bounded.
        sqlx::query("DELETE FROM ephemeral_exchange_sessions WHERE expires_at <= $1")
            .bind(issued_at)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_err("prune expired ephemeral exchange sessions", &err))?;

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
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_err("insert ephemeral exchange session", &err))?;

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
        assert_eq!(EMBEDDED_MIGRATIONS.len(), 7);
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
}
