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
use veil_core::UserId;

use crate::auth::{AccountRole, AccountStatus};
use crate::error::ServerError;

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

const EMBEDDED_MIGRATIONS: &[(i64, &str, &str)] =
    &[(1, "0001_identity_and_totp", MIGRATION_0001_SQL)];

/// Fixed PostgreSQL advisory transaction lock key serializing startup migrations
/// across concurrent `veil-server` replicas.
const MIGRATION_ADVISORY_LOCK_KEY: i64 = 7_423_891_001;

/// Fixed PostgreSQL advisory transaction lock key serializing initial admin bootstrap.
const ADMIN_BOOTSTRAP_ADVISORY_LOCK_KEY: i64 = 7_423_891_002;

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
}
