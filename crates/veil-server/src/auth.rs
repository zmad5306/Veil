//! Native user account management, Argon2id credential hashing, credential
//! rotation, short-lived session lifecycle, and immediate revocation.

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher as _, PasswordVerifier as _, Version,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use uuid::Uuid;
use veil_core::{DeviceId, UserId};

use crate::config::{Argon2Config, ServerConfig};
use crate::error::ServerError;
use crate::secret::{SecretString, generate_opaque_token, hash_token};
use crate::store::{
    AccountRecord, Clock, IdentityStore, PasswordRotation, SessionCreationLimits, SessionRecord,
    SessionRotation, StatusTransitionResult,
};

/// Minimum allowed plaintext password length.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Maximum allowed plaintext password length (prevents denial-of-service on Argon2id).
pub const MAX_PASSWORD_LEN: usize = 256;

/// Account lifecycle state managed by the Orchestration Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    /// Account is active and permitted to authenticate.
    Active,
    /// Account is temporarily suspended; active sessions are invalidated.
    Suspended,
    /// Account is permanently revoked; key envelope retrieval is blocked.
    Revoked,
}

impl AccountStatus {
    /// Serializes the status to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }

    /// Parses a database status string back into [`AccountStatus`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "revoked" => Ok(Self::Revoked),
            other => Err(ServerError::Internal(format!(
                "unknown account status in database: `{other}`"
            ))),
        }
    }
}

/// Account authorization role managed by the Orchestration Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountRole {
    /// Standard authenticated Veil user.
    User,
    /// Administrator permitted to manage account lifecycle and policies.
    Admin,
}

impl AccountRole {
    /// Serializes the role to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Admin => "admin",
        }
    }

    /// Parses a database role string back into [`AccountRole`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "user" => Ok(Self::User),
            "admin" => Ok(Self::Admin),
            other => Err(ServerError::Internal(format!(
                "unknown account role in database: `{other}`"
            ))),
        }
    }
}

/// Authenticated session identity summary attached to verified server requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionClaims {
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Normalized username for the authenticated user.
    pub username: String,
    /// Active session identifier.
    pub session_id: Uuid,
    /// Account authorization role.
    pub role: AccountRole,
    /// Optional `device_id` permanently bound to this session upon first verified `DPoP` proof or enrollment.
    pub device_id: Option<DeviceId>,
    /// Whether mandatory TOTP MFA verification has been completed for this request.
    pub totp_verified: bool,
    /// Timestamp when the verified TOTP step-up assertion was issued, if present.
    pub totp_verified_at: Option<DateTime<Utc>>,
    /// Expiration timestamp of the access token.
    pub expires_at: DateTime<Utc>,
}

/// Public, secret-free summary of a registered user account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Opaque user identifier.
    pub user_id: String,
    /// Normalized username.
    pub username: String,
    /// Assigned role.
    pub role: AccountRole,
    /// Current lifecycle state.
    pub status: AccountStatus,
    /// Monotonic credential version counter.
    pub credentials_version: i64,
    /// Account creation timestamp.
    pub created_at: DateTime<Utc>,
}

impl From<&AccountRecord> for AccountSummary {
    fn from(record: &AccountRecord) -> Self {
        Self {
            user_id: record.user_id.as_str().to_owned(),
            username: record.username.clone(),
            role: record.role,
            status: record.status,
            credentials_version: record.credentials_version,
            created_at: record.created_at,
        }
    }
}

/// Issued short-lived session token pair returned on login or refresh.
///
/// `Debug` redacts both `access_token` and `refresh_token`.
#[derive(Clone, Serialize, Deserialize)]
pub struct IssuedSession {
    /// Opaque user identifier.
    pub user_id: String,
    /// Session identifier.
    pub session_id: Uuid,
    /// Account role.
    pub role: AccountRole,
    /// Short-lived opaque bearer access token (never logged).
    pub access_token: String,
    /// Opaque refresh token for rotating the session (never logged).
    pub refresh_token: String,
    /// Access token lifetime in seconds.
    pub expires_in: i64,
    /// Access token expiration timestamp.
    pub access_expires_at: DateTime<Utc>,
    /// Refresh token expiration timestamp.
    pub refresh_expires_at: DateTime<Utc>,
    /// Whether the user has completed TOTP MFA enrollment.
    pub totp_enrolled: bool,
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSession")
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

/// Summary returned after successful credential rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRotationResult {
    /// Opaque user identifier.
    pub user_id: String,
    /// Incremented credential version counter.
    pub credentials_version: i64,
    /// Number of other active sessions immediately invalidated.
    pub revoked_other_sessions: u64,
}

struct QueueWaiterGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for QueueWaiterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn argon2_busy_error() -> ServerError {
    ServerError::TooManyRequests {
        code: "AUTH_BUSY",
        message: "authentication service is temporarily saturated; retry shortly".to_owned(),
        retry_after_secs: 1,
    }
}

/// Native identity and session management service.
pub struct AuthService {
    config: Arc<ServerConfig>,
    store: Arc<dyn IdentityStore>,
    clock: Arc<dyn Clock>,
    dummy_hash: String,
    argon2_semaphore: Arc<Semaphore>,
    argon2_queued_waiters: Arc<AtomicUsize>,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("config", &self.config)
            .field("store", &self.store)
            .field("clock", &self.clock)
            .field("dummy_hash", &"[REDACTED]")
            .field(
                "argon2_available_permits",
                &self.argon2_semaphore.available_permits(),
            )
            .field(
                "argon2_queued_waiters",
                &self.argon2_queued_waiters.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl AuthService {
    /// Constructs a new [`AuthService`] with a precomputed dummy `Argon2id` hash
    /// for constant-work rejection of unknown usernames and a bounded `Argon2id`
    /// concurrency admission semaphore.
    pub fn new(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let dummy_hash = hash_password_argon2id("veil_dummy_timing_pad_password!", config.argon2)?;
        let permits = config.argon2_max_concurrency.max(1);
        Ok(Self {
            config,
            store,
            clock,
            dummy_hash,
            argon2_semaphore: Arc::new(Semaphore::new(permits)),
            argon2_queued_waiters: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[cfg(test)]
    pub(crate) fn argon2_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.argon2_semaphore)
    }

    async fn acquire_argon2_permit(&self) -> Result<OwnedSemaphorePermit, ServerError> {
        match Arc::clone(&self.argon2_semaphore).try_acquire_owned() {
            Ok(permit) => return Ok(permit),
            Err(TryAcquireError::Closed) => {
                return Err(ServerError::Internal(
                    "Argon2 admission semaphore closed".to_owned(),
                ));
            }
            Err(TryAcquireError::NoPermits) => {}
        }

        let max_waiters = self.config.argon2_max_queue_waiters;
        let wait_ms = self.config.argon2_queue_wait_ms;
        if max_waiters == 0 || wait_ms == 0 {
            return Err(argon2_busy_error());
        }

        // Atomically reserve a bounded waiter slot to prevent unbounded queue heap growth.
        loop {
            let current = self.argon2_queued_waiters.load(Ordering::Acquire);
            if current >= max_waiters {
                return Err(argon2_busy_error());
            }
            if self
                .argon2_queued_waiters
                .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        let _waiter_guard = QueueWaiterGuard {
            counter: Arc::clone(&self.argon2_queued_waiters),
        };

        match tokio::time::timeout(
            Duration::from_millis(wait_ms),
            Arc::clone(&self.argon2_semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(ServerError::Internal(
                "Argon2 admission semaphore closed".to_owned(),
            )),
            Err(_) => Err(argon2_busy_error()),
        }
    }

    async fn run_argon2_blocking<T, F>(
        &self,
        op_name: &'static str,
        work: F,
    ) -> Result<T, ServerError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, ServerError> + Send + 'static,
    {
        let permit = self.acquire_argon2_permit().await?;
        tokio::task::spawn_blocking(move || {
            // Keep the concurrency permit alive until the blocking Argon2id computation
            // finishes, even if the caller's HTTP future is dropped/cancelled mid-flight.
            let _permit = permit;
            work()
        })
        .await
        .map_err(|err| ServerError::Internal(format!("{op_name} worker failed: {err}")))?
    }

    /// Verifies the authenticated caller's current password via `Argon2id` under
    /// admission control before allowing sensitive first-factor actions such as
    /// initiating TOTP MFA enrollment, returning the account's observed
    /// `credentials_version` so callers can guard downstream writes atomically.
    pub async fn verify_current_password(
        &self,
        user_id: &UserId,
        current_password: &SecretString,
    ) -> Result<i64, ServerError> {
        let raw = current_password.expose_secret();
        if raw.is_empty() || raw.len() > MAX_PASSWORD_LEN {
            return Err(ServerError::InvalidCredentials);
        }

        let account = self
            .store
            .find_account_by_id(user_id)
            .await?
            .ok_or(ServerError::SessionInvalid)?;

        if account.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }

        let credentials_version = account.credentials_version;
        let stored_hash = account.password_hash;
        let current_clone = current_password.clone();
        let verified = self
            .run_argon2_blocking("password verify", move || {
                verify_password_argon2id(current_clone.expose_secret(), &stored_hash)
            })
            .await?;

        if !verified {
            return Err(ServerError::InvalidCredentials);
        }
        Ok(credentials_version)
    }

    /// Registers a new user account with a per-user salted `Argon2id` password hash.
    pub async fn register(
        &self,
        username: &str,
        password: &SecretString,
        role: AccountRole,
    ) -> Result<AccountSummary, ServerError> {
        let normalized = normalize_and_validate_username(username)?;
        validate_password_policy(password.expose_secret())?;

        let password_clone = password.clone();
        let argon2_cfg = self.config.argon2;
        let password_hash = self
            .run_argon2_blocking("password hashing", move || {
                hash_password_argon2id(password_clone.expose_secret(), argon2_cfg)
            })
            .await?;

        let now = self.clock.now();
        let user_id = UserId::new(format!("usr_{}", Uuid::new_v4().simple()))?;
        let record = AccountRecord {
            user_id: user_id.clone(),
            username: normalized,
            password_hash,
            role,
            status: AccountStatus::Active,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
            status_changed_at: None,
        };

        self.store.create_account(record.clone()).await?;
        tracing::info!(
            user_id = %record.user_id,
            role = record.role.as_db_str(),
            "registered new account"
        );
        Ok(AccountSummary::from(&record))
    }

    /// Bootstraps the initial administrator account atomically, succeeding only
    /// when no administrator account exists yet.
    pub async fn bootstrap_initial_admin(
        &self,
        username: &str,
        password: &SecretString,
    ) -> Result<AccountSummary, ServerError> {
        let normalized = normalize_and_validate_username(username)?;
        validate_password_policy(password.expose_secret())?;

        let password_clone = password.clone();
        let argon2_cfg = self.config.argon2;
        let password_hash = self
            .run_argon2_blocking("password hashing", move || {
                hash_password_argon2id(password_clone.expose_secret(), argon2_cfg)
            })
            .await?;

        let now = self.clock.now();
        let user_id = UserId::new(format!("usr_{}", Uuid::new_v4().simple()))?;
        let record = AccountRecord {
            user_id: user_id.clone(),
            username: normalized,
            password_hash,
            role: AccountRole::Admin,
            status: AccountStatus::Active,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
            status_changed_at: None,
        };

        self.store.create_initial_admin(record.clone()).await?;
        tracing::info!(
            user_id = %record.user_id,
            "bootstrapped initial administrator account"
        );
        Ok(AccountSummary::from(&record))
    }

    /// Authenticates a user via Argon2id password verification and issues a
    /// short-lived session token pair.
    pub async fn login(
        &self,
        username: &str,
        password: &SecretString,
    ) -> Result<IssuedSession, ServerError> {
        let normalized = username.trim().to_ascii_lowercase();
        if normalized.is_empty() || password.expose_secret().len() > MAX_PASSWORD_LEN {
            return Err(ServerError::InvalidCredentials);
        }

        let maybe_account = self.store.find_account_by_username(&normalized).await?;

        let (stored_hash, account_opt) = if let Some(account) = maybe_account {
            (account.password_hash.clone(), Some(account))
        } else {
            (self.dummy_hash.clone(), None)
        };

        let password_clone = password.clone();
        let verified = self
            .run_argon2_blocking("password verify", move || {
                verify_password_argon2id(password_clone.expose_secret(), &stored_hash)
            })
            .await?;

        let Some(account) = account_opt else {
            return Err(ServerError::InvalidCredentials);
        };

        if !verified {
            tracing::warn!(user_id = %account.user_id, "login failed: invalid credentials");
            return Err(ServerError::InvalidCredentials);
        }

        if account.status != AccountStatus::Active {
            tracing::warn!(
                user_id = %account.user_id,
                status = account.status.as_db_str(),
                "login rejected: account is inactive"
            );
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }

        let now = self.clock.now();
        let access_token = generate_opaque_token();
        let refresh_token = generate_opaque_token();
        let access_expires_at = now + TimeDelta::seconds(self.config.access_token_ttl_secs);
        let refresh_expires_at = now + TimeDelta::seconds(self.config.refresh_token_ttl_secs);
        let session_id = Uuid::new_v4();

        let session = SessionRecord {
            session_id,
            user_id: account.user_id.clone(),
            device_id: None,
            access_token_hash: hash_token(access_token.expose_secret()),
            refresh_token_hash: hash_token(refresh_token.expose_secret()),
            access_expires_at,
            refresh_expires_at,
            revoked_at: None,
            created_at: now,
            last_refreshed_at: None,
        };
        self.store
            .create_session(
                session,
                account.credentials_version,
                SessionCreationLimits {
                    max_active_per_user: self.config.max_active_sessions_per_user,
                    max_retained_per_user: self.config.max_retained_sessions_per_user,
                },
            )
            .await?;

        let totp_enrolled = self
            .store
            .find_totp_enrollment(&account.user_id)
            .await?
            .is_some_and(|rec| rec.confirmed);

        tracing::info!(
            user_id = %account.user_id,
            session_id = %session_id,
            "issued authenticated session"
        );

        Ok(IssuedSession {
            user_id: account.user_id.as_str().to_owned(),
            session_id,
            role: account.role,
            access_token: access_token.expose_secret().to_owned(),
            refresh_token: refresh_token.expose_secret().to_owned(),
            expires_in: self.config.access_token_ttl_secs,
            access_expires_at,
            refresh_expires_at,
            totp_enrolled,
        })
    }

    /// Validates an opaque bearer access token and checks live session and
    /// account status (ensuring disabled/revoked accounts fail immediately).
    pub async fn authenticate_access_token(
        &self,
        raw_access_token: &str,
    ) -> Result<SessionClaims, ServerError> {
        if raw_access_token.trim().is_empty() {
            return Err(ServerError::SessionInvalid);
        }

        let token_hash = hash_token(raw_access_token);
        let session = self
            .store
            .find_session_by_access_hash(&token_hash)
            .await?
            .ok_or(ServerError::SessionInvalid)?;

        let account = self
            .store
            .find_account_by_id(&session.user_id)
            .await?
            .ok_or(ServerError::SessionInvalid)?;

        if account.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }

        if session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }

        let now = self.clock.now();
        if now >= session.access_expires_at {
            return Err(ServerError::SessionExpired);
        }

        Ok(SessionClaims {
            user_id: account.user_id,
            username: account.username,
            session_id: session.session_id,
            role: account.role,
            device_id: session.device_id,
            totp_verified: false,
            totp_verified_at: None,
            expires_at: session.access_expires_at,
        })
    }

    /// Validates a refresh token against the store without rotating it, returning
    /// the live `(AccountRecord, SessionRecord)` so callers (e.g., `POST /v1/auth/refresh`)
    /// can enforce per-request `DPoP` strictly before rotating session tokens.
    pub async fn inspect_refresh_session(
        &self,
        raw_refresh_token: &SecretString,
    ) -> Result<(AccountRecord, SessionRecord), ServerError> {
        let token_hash = hash_token(raw_refresh_token.expose_secret());
        let session = self
            .store
            .find_session_by_refresh_hash(&token_hash)
            .await?
            .ok_or(ServerError::SessionInvalid)?;

        let account = self
            .store
            .find_account_by_id(&session.user_id)
            .await?
            .ok_or(ServerError::SessionInvalid)?;

        if account.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }

        if session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }

        let now = self.clock.now();
        if now >= session.refresh_expires_at {
            return Err(ServerError::SessionExpired);
        }

        Ok((account, session))
    }

    /// Completes refresh-token rotation for a previously validated `(account, session)` pair,
    /// preserving any bound `sessions.device_id`.
    ///
    /// When `require_unbound` is `true`, the store atomically asserts `device_id IS NULL`
    /// during rotation and returns [`ServerError::DpopProofMissing`] if the session became
    /// bound concurrently between inspection and rotation.
    pub async fn rotate_verified_refresh_session(
        &self,
        account: &AccountRecord,
        session: &SessionRecord,
        raw_refresh_token: &SecretString,
        require_unbound: bool,
    ) -> Result<IssuedSession, ServerError> {
        let now = self.clock.now();
        let token_hash = hash_token(raw_refresh_token.expose_secret());
        let new_access_token = generate_opaque_token();
        let new_refresh_token = generate_opaque_token();
        let new_access_expires_at = now + TimeDelta::seconds(self.config.access_token_ttl_secs);
        let new_refresh_expires_at = now + TimeDelta::seconds(self.config.refresh_token_ttl_secs);

        self.store
            .rotate_session_tokens(SessionRotation {
                session_id: session.session_id,
                expected_refresh_hash: token_hash,
                new_access_hash: hash_token(new_access_token.expose_secret()),
                new_refresh_hash: hash_token(new_refresh_token.expose_secret()),
                new_access_expires_at,
                new_refresh_expires_at,
                now,
                require_unbound,
            })
            .await?;

        let totp_enrolled = self
            .store
            .find_totp_enrollment(&account.user_id)
            .await?
            .is_some_and(|rec| rec.confirmed);

        tracing::info!(
            user_id = %account.user_id,
            session_id = %session.session_id,
            "rotated session tokens"
        );

        Ok(IssuedSession {
            user_id: account.user_id.as_str().to_owned(),
            session_id: session.session_id,
            role: account.role,
            access_token: new_access_token.expose_secret().to_owned(),
            refresh_token: new_refresh_token.expose_secret().to_owned(),
            expires_in: self.config.access_token_ttl_secs,
            access_expires_at: new_access_expires_at,
            refresh_expires_at: new_refresh_expires_at,
            totp_enrolled,
        })
    }

    /// Exchanges a valid refresh token for a freshly rotated access + refresh
    /// token pair. Rejects expired, revoked, or inactive-account sessions.
    pub async fn refresh_session(
        &self,
        raw_refresh_token: &SecretString,
    ) -> Result<IssuedSession, ServerError> {
        let (account, session) = self.inspect_refresh_session(raw_refresh_token).await?;
        self.rotate_verified_refresh_session(&account, &session, raw_refresh_token, false)
            .await
    }

    /// Immediately revokes the caller's session and bound step-up assertions.
    pub async fn logout(&self, claims: &SessionClaims) -> Result<(), ServerError> {
        let now = self.clock.now();
        self.store.revoke_session(claims.session_id, now).await?;
        tracing::info!(
            user_id = %claims.user_id,
            session_id = %claims.session_id,
            "session logged out and revoked"
        );
        Ok(())
    }

    async fn validate_refresh_session(
        &self,
        raw_refresh_token: &SecretString,
    ) -> Result<(AccountRecord, SessionRecord, DateTime<Utc>), ServerError> {
        let raw = raw_refresh_token.expose_secret().trim();
        if raw.is_empty() {
            return Err(ServerError::SessionInvalid);
        }

        let token_hash = hash_token(raw);
        let session = self
            .store
            .find_session_by_refresh_hash(&token_hash)
            .await?
            .ok_or(ServerError::SessionInvalid)?;

        let account = self
            .store
            .find_account_by_id(&session.user_id)
            .await?
            .ok_or(ServerError::SessionInvalid)?;

        if account.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }
        if session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        let now = self.clock.now();
        if now >= session.refresh_expires_at {
            return Err(ServerError::SessionExpired);
        }

        Ok((account, session, now))
    }

    /// Immediately revokes a session and its bound step-up assertions using an
    /// active, unrevoked refresh token (even when the short-lived access token
    /// has already expired).
    pub async fn logout_with_refresh_token(
        &self,
        raw_refresh_token: &SecretString,
    ) -> Result<(), ServerError> {
        let (account, session, now) = self.validate_refresh_session(raw_refresh_token).await?;
        self.store.revoke_session(session.session_id, now).await?;
        tracing::info!(
            user_id = %account.user_id,
            session_id = %session.session_id,
            auth_method = "refresh_token",
            "session logged out and revoked"
        );
        Ok(())
    }

    /// Authenticates a logout request using an optional bearer access token
    /// and/or an optional refresh token, failing closed on any invalid, revoked,
    /// expired, or cross-session mismatched credential combination.
    pub async fn logout_with_credentials(
        &self,
        raw_access_token: Option<&str>,
        raw_refresh_token: Option<&SecretString>,
    ) -> Result<(), ServerError> {
        match (raw_access_token, raw_refresh_token) {
            (None, None) => Err(ServerError::SessionInvalid),
            (Some(raw_access), None) => {
                let claims = self.authenticate_access_token(raw_access).await?;
                self.logout(&claims).await
            }
            (None, Some(raw_refresh)) => self.logout_with_refresh_token(raw_refresh).await,
            (Some(raw_access), Some(raw_refresh)) => {
                match self.authenticate_access_token(raw_access).await {
                    Ok(claims) => {
                        let (_account, refresh_session, _now) =
                            self.validate_refresh_session(raw_refresh).await?;
                        if refresh_session.session_id != claims.session_id {
                            return Err(ServerError::SessionInvalid);
                        }
                        self.logout(&claims).await
                    }
                    Err(ServerError::SessionExpired) => {
                        let (account, session, now) =
                            self.validate_refresh_session(raw_refresh).await?;
                        let presented_access_hash = hash_token(raw_access);
                        if !bool::from(
                            session
                                .access_token_hash
                                .as_slice()
                                .ct_eq(&presented_access_hash),
                        ) {
                            return Err(ServerError::SessionInvalid);
                        }
                        self.store.revoke_session(session.session_id, now).await?;
                        tracing::info!(
                            user_id = %account.user_id,
                            session_id = %session.session_id,
                            auth_method = "refresh_token",
                            "session logged out and revoked"
                        );
                        Ok(())
                    }
                    Err(other) => Err(other),
                }
            }
        }
    }

    /// Verifies the current password, rotates to a new `Argon2id` hash with a
    /// fresh random per-user salt under atomic `credentials_version` + live
    /// confirmed-TOTP step-up guards, and revokes all other active sessions.
    pub async fn rotate_credentials(
        &self,
        claims: &SessionClaims,
        current_password: &SecretString,
        new_password: &SecretString,
        step_up_assertion_id: Option<Uuid>,
    ) -> Result<CredentialRotationResult, ServerError> {
        let raw_current = current_password.expose_secret();
        if raw_current.is_empty() || raw_current.len() > MAX_PASSWORD_LEN {
            return Err(ServerError::InvalidCredentials);
        }

        validate_password_policy(new_password.expose_secret())?;

        if current_password == new_password {
            return Err(ServerError::BadRequest {
                code: "PASSWORD_UNCHANGED",
                message: "new password must differ from current password".to_owned(),
            });
        }

        let account = self
            .store
            .find_account_by_id(&claims.user_id)
            .await?
            .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;

        if account.status != AccountStatus::Active {
            return Err(ServerError::AccountInactive {
                status: account.status,
            });
        }

        let stored_hash = account.password_hash.clone();
        let current_clone = current_password.clone();
        let verified = self
            .run_argon2_blocking("password verify", move || {
                verify_password_argon2id(current_clone.expose_secret(), &stored_hash)
            })
            .await?;

        if !verified {
            return Err(ServerError::InvalidCredentials);
        }

        let new_clone = new_password.clone();
        let argon2_cfg = self.config.argon2;
        let new_hash = self
            .run_argon2_blocking("password hashing", move || {
                hash_password_argon2id(new_clone.expose_secret(), argon2_cfg)
            })
            .await?;

        let now = self.clock.now();
        let (credentials_version, revoked_other_sessions) = self
            .store
            .rotate_password_hash(PasswordRotation {
                user_id: claims.user_id.clone(),
                expected_credentials_version: account.credentials_version,
                new_password_hash: new_hash,
                keep_session_id: claims.session_id,
                step_up_assertion_id,
                now,
            })
            .await?;

        tracing::info!(
            user_id = %claims.user_id,
            credentials_version,
            revoked_other_sessions,
            "rotated user credentials"
        );

        Ok(CredentialRotationResult {
            user_id: claims.user_id.as_str().to_owned(),
            credentials_version,
            revoked_other_sessions,
        })
    }

    /// Administratively updates an account's status, immediately invalidating
    /// all active sessions and step-up tokens when suspended or revoked.
    pub async fn set_account_status(
        &self,
        actor: &SessionClaims,
        target_user_id: &UserId,
        new_status: AccountStatus,
    ) -> Result<StatusTransitionResult, ServerError> {
        let now = self.clock.now();
        let result = self
            .store
            .set_account_status(target_user_id, new_status, now)
            .await?;

        tracing::info!(
            actor_user_id = %actor.user_id,
            target_user_id = %target_user_id,
            new_status = new_status.as_db_str(),
            revoked_sessions = result.revoked_sessions,
            "updated account lifecycle status"
        );

        Ok(result)
    }

    /// Fetches a secret-free summary of an account by `UserId`.
    pub async fn get_account_summary(
        &self,
        target_user_id: &UserId,
    ) -> Result<AccountSummary, ServerError> {
        let account = self
            .store
            .find_account_by_id(target_user_id)
            .await?
            .ok_or_else(|| ServerError::NotFound("account not found".to_owned()))?;
        Ok(AccountSummary::from(&account))
    }
}

fn normalize_and_validate_username(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'+'));
    if trimmed.len() < 3 || trimmed.len() > 128 || !valid_chars {
        return Err(ServerError::BadRequest {
            code: "INVALID_USERNAME",
            message:
                "username must be 3-128 ASCII characters (letters, digits, '.', '_', '-', '+', '@')"
                    .to_owned(),
        });
    }
    Ok(trimmed)
}

fn validate_password_policy(password: &str) -> Result<(), ServerError> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(ServerError::BadRequest {
            code: "WEAK_PASSWORD",
            message: format!("password must be at least {MIN_PASSWORD_LEN} characters long"),
        });
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(ServerError::BadRequest {
            code: "WEAK_PASSWORD",
            message: format!("password must not exceed {MAX_PASSWORD_LEN} characters"),
        });
    }
    Ok(())
}

/// Hashes a plaintext password using Argon2id v0x13 with a cryptographically
/// random per-user salt.
pub fn hash_password_argon2id(password: &str, cfg: Argon2Config) -> Result<String, ServerError> {
    let params = Params::new(cfg.memory_kib, cfg.iterations, cfg.parallelism, Some(32))
        .map_err(|err| ServerError::Internal(format!("invalid Argon2id params: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::generate(&mut ArgonOsRng);

    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| ServerError::Internal(format!("Argon2id hashing failed: {err}")))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored PHC-formatted Argon2id hash.
pub fn verify_password_argon2id(password: &str, phc_hash: &str) -> Result<bool, ServerError> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|err| ServerError::Internal(format!("malformed stored password hash: {err}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_uses_per_user_random_salts_and_verifies_production_params() {
        let cfg = Argon2Config::default();
        let h1 = hash_password_argon2id("CorrectHorseBatteryStaple!", cfg).unwrap();
        let h2 = hash_password_argon2id("CorrectHorseBatteryStaple!", cfg).unwrap();

        assert!(h1.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_ne!(h1, h2, "per-user salts must produce distinct hashes");
        assert!(verify_password_argon2id("CorrectHorseBatteryStaple!", &h1).unwrap());
        assert!(!verify_password_argon2id("WrongPassword123456", &h1).unwrap());
    }

    #[test]
    fn issued_session_debug_redacts_tokens() {
        let now = Utc::now();
        let session = IssuedSession {
            user_id: "usr_test".to_owned(),
            session_id: Uuid::new_v4(),
            role: AccountRole::User,
            access_token: "super_secret_access_token_xyz".to_owned(),
            refresh_token: "super_secret_refresh_token_abc".to_owned(),
            expires_in: 900,
            access_expires_at: now,
            refresh_expires_at: now,
            totp_enrolled: false,
        };
        let debug_str = format!("{session:?}");
        assert!(!debug_str.contains("super_secret_access_token_xyz"));
        assert!(!debug_str.contains("super_secret_refresh_token_abc"));
        assert!(debug_str.contains("REDACTED"));
    }

    #[tokio::test]
    async fn argon2_admission_semaphore_rejects_with_429_when_saturated_and_recovers() {
        use crate::store::{InMemoryIdentityStore, TestClock};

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
        let auth = AuthService::new(Arc::new(cfg), store, clock).unwrap();

        let pw = SecretString::new("VeryStrongPassword!123");
        let registered = auth
            .register("sat_user@veil.test", &pw, AccountRole::User)
            .await
            .unwrap();
        let user_id = UserId::new(registered.user_id).unwrap();

        // Hold the sole semaphore permit to deterministically saturate Argon2id admission.
        let held_permit = Arc::clone(&auth.argon2_semaphore)
            .try_acquire_owned()
            .unwrap();

        let reg_err = auth
            .register("sat_user_2@veil.test", &pw, AccountRole::User)
            .await
            .unwrap_err();
        assert!(matches!(
            reg_err,
            ServerError::TooManyRequests {
                code: "AUTH_BUSY",
                retry_after_secs: 1,
                ..
            }
        ));

        let login_err = auth.login("sat_user@veil.test", &pw).await.unwrap_err();
        assert!(matches!(
            login_err,
            ServerError::TooManyRequests {
                code: "AUTH_BUSY",
                retry_after_secs: 1,
                ..
            }
        ));

        // Unknown-user login also respects the concurrency cap before running dummy verification.
        let unknown_busy = auth.login("unknown_user@veil.test", &pw).await.unwrap_err();
        assert!(matches!(
            unknown_busy,
            ServerError::TooManyRequests {
                code: "AUTH_BUSY",
                retry_after_secs: 1,
                ..
            }
        ));

        let verify_err = auth
            .verify_current_password(&user_id, &pw)
            .await
            .unwrap_err();
        assert!(matches!(
            verify_err,
            ServerError::TooManyRequests {
                code: "AUTH_BUSY",
                retry_after_secs: 1,
                ..
            }
        ));

        // Release permit -> admitted requests succeed and unknown user fails with InvalidCredentials.
        drop(held_permit);
        auth.verify_current_password(&user_id, &pw).await.unwrap();
        assert!(matches!(
            auth.login("unknown_user@veil.test", &pw).await,
            Err(ServerError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn argon2_bounded_waiter_queue_rejects_overflow_immediately() {
        use crate::store::{InMemoryIdentityStore, TestClock};

        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5a".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.argon2_max_concurrency = 1;
        cfg.argon2_max_queue_waiters = 1;
        cfg.argon2_queue_wait_ms = 5_000;

        let store = Arc::new(InMemoryIdentityStore::new());
        let clock = Arc::new(TestClock::new(Utc::now()));
        let auth = Arc::new(AuthService::new(Arc::new(cfg), store, clock).unwrap());

        let held_permit = Arc::clone(&auth.argon2_semaphore)
            .try_acquire_owned()
            .unwrap();

        // Spawn 1 waiter to occupy the sole waiter slot.
        let auth_waiter = Arc::clone(&auth);
        let waiter_task = tokio::spawn(async move {
            let pw = SecretString::new("WaiterStrongPass!123");
            auth_waiter.login("missing@veil.test", &pw).await
        });

        // Wait briefly until the waiter increments argon2_queued_waiters.
        for _ in 0..50 {
            if auth.argon2_queued_waiters.load(Ordering::Acquire) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(auth.argon2_queued_waiters.load(Ordering::Acquire), 1);

        // Second waiter MUST immediately fail fast with 429 AUTH_BUSY (not wait 5 seconds).
        let overflow_err = auth
            .login(
                "missing2@veil.test",
                &SecretString::new("OverflowStrongPass!1"),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            overflow_err,
            ServerError::TooManyRequests {
                code: "AUTH_BUSY",
                retry_after_secs: 1,
                ..
            }
        ));

        // Release permit so waiter completes cleanly and releases its waiter counter.
        drop(held_permit);
        assert!(matches!(
            waiter_task.await.unwrap(),
            Err(ServerError::InvalidCredentials)
        ));
        assert_eq!(auth.argon2_queued_waiters.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn rotate_credentials_rejects_empty_and_oversized_current_password_before_argon2() {
        use crate::store::{InMemoryIdentityStore, TestClock};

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
        let auth = AuthService::new(Arc::new(cfg), store, clock).unwrap();

        let pw = SecretString::new("RotateLenStrongPass!1");
        auth.register("rot_len@veil.test", &pw, AccountRole::User)
            .await
            .unwrap();
        let issued = auth.login("rot_len@veil.test", &pw).await.unwrap();
        let claims = auth
            .authenticate_access_token(&issued.access_token)
            .await
            .unwrap();

        // Hold the sole Argon2id permit so any Argon2id call would return 429 AUTH_BUSY instead.
        let _held_permit = Arc::clone(&auth.argon2_semaphore)
            .try_acquire_owned()
            .unwrap();

        let new_pw = SecretString::new("RotateLenNewStrongPass!2");
        let empty_err = auth
            .rotate_credentials(&claims, &SecretString::new(""), &new_pw, None)
            .await
            .unwrap_err();
        assert!(matches!(empty_err, ServerError::InvalidCredentials));

        let oversized_current = SecretString::new("A".repeat(MAX_PASSWORD_LEN + 1));
        let oversized_err = auth
            .rotate_credentials(&claims, &oversized_current, &new_pw, None)
            .await
            .unwrap_err();
        assert!(matches!(oversized_err, ServerError::InvalidCredentials));
    }
}
