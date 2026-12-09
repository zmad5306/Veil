//! Native user account management, Argon2id credential hashing, credential
//! rotation, short-lived session lifecycle, and immediate revocation.

use core::fmt;
use std::sync::Arc;

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher as _, PasswordVerifier as _, Version,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use veil_core::UserId;

use crate::config::{Argon2Config, ServerConfig};
use crate::error::ServerError;
use crate::secret::{SecretString, generate_opaque_token, hash_token};
use crate::store::{
    AccountRecord, Clock, IdentityStore, SessionRecord, SessionRotation, StatusTransitionResult,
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

/// Native identity and session management service.
pub struct AuthService {
    config: Arc<ServerConfig>,
    store: Arc<dyn IdentityStore>,
    clock: Arc<dyn Clock>,
    dummy_hash: String,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("config", &self.config)
            .field("store", &self.store)
            .field("clock", &self.clock)
            .field("dummy_hash", &"[REDACTED]")
            .finish()
    }
}

impl AuthService {
    /// Constructs a new [`AuthService`] with a precomputed dummy Argon2id hash
    /// for constant-work rejection of unknown usernames.
    pub fn new(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let dummy_hash = hash_password_argon2id("veil_dummy_timing_pad_password!", config.argon2)?;
        Ok(Self {
            config,
            store,
            clock,
            dummy_hash,
        })
    }

    /// Registers a new user account with a per-user salted Argon2id password hash.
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
        let password_hash = tokio::task::spawn_blocking(move || {
            hash_password_argon2id(password_clone.expose_secret(), argon2_cfg)
        })
        .await
        .map_err(|err| ServerError::Internal(format!("password hashing worker failed: {err}")))??;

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
        let password_hash = tokio::task::spawn_blocking(move || {
            hash_password_argon2id(password_clone.expose_secret(), argon2_cfg)
        })
        .await
        .map_err(|err| ServerError::Internal(format!("password hashing worker failed: {err}")))??;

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
        let verified = tokio::task::spawn_blocking(move || {
            verify_password_argon2id(password_clone.expose_secret(), &stored_hash)
        })
        .await
        .map_err(|err| ServerError::Internal(format!("password verify worker failed: {err}")))??;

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
            access_token_hash: hash_token(access_token.expose_secret()),
            refresh_token_hash: hash_token(refresh_token.expose_secret()),
            access_expires_at,
            refresh_expires_at,
            revoked_at: None,
            created_at: now,
            last_refreshed_at: None,
        };
        self.store.create_session(session).await?;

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
            totp_verified: false,
            totp_verified_at: None,
            expires_at: session.access_expires_at,
        })
    }

    /// Exchanges a valid refresh token for a freshly rotated access + refresh
    /// token pair. Rejects expired, revoked, or inactive-account sessions.
    pub async fn refresh_session(
        &self,
        raw_refresh_token: &SecretString,
    ) -> Result<IssuedSession, ServerError> {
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

    /// Verifies the current password, rotates to a new Argon2id hash with a
    /// fresh random per-user salt, and revokes all other active sessions.
    pub async fn rotate_credentials(
        &self,
        claims: &SessionClaims,
        current_password: &SecretString,
        new_password: &SecretString,
    ) -> Result<CredentialRotationResult, ServerError> {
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

        let stored_hash = account.password_hash.clone();
        let current_clone = current_password.clone();
        let verified = tokio::task::spawn_blocking(move || {
            verify_password_argon2id(current_clone.expose_secret(), &stored_hash)
        })
        .await
        .map_err(|err| ServerError::Internal(format!("password verify worker failed: {err}")))??;

        if !verified {
            return Err(ServerError::InvalidCredentials);
        }

        let new_clone = new_password.clone();
        let argon2_cfg = self.config.argon2;
        let new_hash = tokio::task::spawn_blocking(move || {
            hash_password_argon2id(new_clone.expose_secret(), argon2_cfg)
        })
        .await
        .map_err(|err| ServerError::Internal(format!("password hashing worker failed: {err}")))??;

        let now = self.clock.now();
        let (credentials_version, revoked_other_sessions) = self
            .store
            .rotate_password_hash(&claims.user_id, new_hash, claims.session_id, now)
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
}
