//! Protocol-level RFC 6238 Time-based One-Time Password (TOTP) MFA provisioning,
//! AES-256-GCM encrypted-at-rest seed storage, monotonic time-step replay
//! protection, brute-force rate limiting, and short-lived step-up assertions.

use core::fmt;
use std::sync::Arc;

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use chrono::{DateTime, TimeDelta, Utc};
use hkdf::Hkdf;
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use totp_rs::{Algorithm, TOTP};
use uuid::Uuid;
use veil_core::UserId;
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::secret::{
    SecretBytes32, SecretString, constant_time_str_eq, generate_opaque_token, hash_token,
};
use crate::store::{
    Clock, IdentityStore, StepUpRecord, TotpCommitOutcome, TotpEnrollmentRecord, TotpRateLimitState,
};

/// Standard RFC 6238 TOTP digit count.
pub const TOTP_DIGITS: usize = 6;

/// Standard RFC 6238 TOTP time-step period in seconds.
pub const TOTP_PERIOD_SECS: u64 = 30;

/// Allowed clock skew in time-steps (±1 step = ±30 seconds).
pub const TOTP_SKEW_STEPS: u8 = 1;

/// Raw TOTP secret length in bytes (160 bits, RFC 4226 / RFC 6238 recommended minimum).
const TOTP_SEED_BYTES: usize = 20;

const HKDF_SALT: &[u8] = b"veil-server:totp-seed-hkdf-salt:v1";
const HKDF_INFO: &[u8] = b"veil-server:totp-seed-aes256gcm:v1";

/// Result of verifying a client-supplied TOTP MFA code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpVerification {
    /// Code matched within the permitted clock-skew window and was not replayed.
    Verified,
    /// Code was invalid, expired, or already consumed.
    Rejected,
}

/// Encrypted-at-rest TOTP seed container.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedTotpSeed {
    /// AES-256-GCM ciphertext with appended 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
    /// Random 96-bit AES-GCM nonce.
    pub nonce: [u8; 12],
    /// Key version identifier.
    pub key_version: i32,
}

impl fmt::Debug for EncryptedTotpSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedTotpSeed")
            .field("ciphertext", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Derives an AES-256-GCM key via HKDF-SHA256 from the server master key and
/// authenticates every TOTP seed ciphertext against its owning `UserId`.
pub struct TotpSeedCipher {
    subkey: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for TotpSeedCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSeedCipher")
            .field("subkey", &"[REDACTED]")
            .finish()
    }
}

impl TotpSeedCipher {
    /// Derives the AES-256-GCM subkey from `master_key` using HKDF-SHA256.
    pub fn from_master_key(master_key: &SecretBytes32) -> Result<Self, ServerError> {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), master_key.expose_bytes());
        let mut subkey = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO, subkey.as_mut()).map_err(|_| {
            ServerError::Internal("HKDF expansion failed for TOTP cipher".to_owned())
        })?;
        Ok(Self { subkey })
    }

    /// Encrypts raw TOTP seed bytes with AES-256-GCM bound to `user_id` via AAD.
    pub fn encrypt_seed(
        &self,
        user_id: &UserId,
        raw_seed: &[u8],
    ) -> Result<EncryptedTotpSeed, ServerError> {
        let cipher = Aes256Gcm::new_from_slice(self.subkey.as_slice())
            .map_err(|_| ServerError::Internal("failed to initialize AES-256-GCM".to_owned()))?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);
        let aad = seed_aad(user_id);

        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: raw_seed,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| ServerError::Internal("failed to encrypt TOTP seed".to_owned()))?;

        Ok(EncryptedTotpSeed {
            ciphertext,
            nonce: nonce_bytes,
            key_version: 1,
        })
    }

    /// Decrypts a stored TOTP seed into a zeroizing buffer, verifying the AAD
    /// binds the ciphertext to `user_id`.
    pub fn decrypt_seed(
        &self,
        user_id: &UserId,
        encrypted: &EncryptedTotpSeed,
    ) -> Result<Zeroizing<Vec<u8>>, ServerError> {
        let cipher = Aes256Gcm::new_from_slice(self.subkey.as_slice())
            .map_err(|_| ServerError::Internal("failed to initialize AES-256-GCM".to_owned()))?;
        let nonce = Nonce::from(encrypted.nonce);
        let aad = seed_aad(user_id);

        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: encrypted.ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| ServerError::Internal("failed to decrypt stored TOTP seed".to_owned()))?;

        Ok(Zeroizing::new(plaintext))
    }
}

fn seed_aad(user_id: &UserId) -> String {
    format!("veil:totp:seed:v1:{user_id}")
}

/// One-time TOTP provisioning payload returned during enrollment.
///
/// `Debug` redacts both `otpauth_uri` and `secret_base32`.
#[derive(Clone, Serialize, Deserialize)]
pub struct TotpEnrollmentPayload {
    /// RFC 6238 `otpauth://totp/...` provisioning URI for authenticator QR generation.
    pub otpauth_uri: String,
    /// Base32-encoded TOTP secret for manual authenticator entry (shown once).
    pub secret_base32: String,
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

impl fmt::Debug for TotpEnrollmentPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollmentPayload")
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

/// Fresh TOTP step-up assertion returned after successful TOTP confirmation or
/// verification.
///
/// `Debug` redacts `step_up_token`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StepUpAssertionResponse {
    /// Opaque step-up token to send in the `X-Veil-Step-Up` header on sensitive routes.
    pub step_up_token: String,
    /// Remaining freshness lifetime in seconds.
    pub expires_in: i64,
    /// Timestamp when the step-up verification was issued.
    pub verified_at: DateTime<Utc>,
    /// Timestamp when the step-up assertion expires.
    pub expires_at: DateTime<Utc>,
    /// Whether TOTP enrollment is confirmed for the account.
    pub totp_confirmed: bool,
}

impl fmt::Debug for StepUpAssertionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpAssertionResponse")
            .field("step_up_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("verified_at", &self.verified_at)
            .field("expires_at", &self.expires_at)
            .field("totp_confirmed", &self.totp_confirmed)
            .finish()
    }
}

/// Verified step-up context attached to sensitive requests by the protocol-level
/// step-up middleware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpClaims {
    /// Assertion identifier.
    pub assertion_id: Uuid,
    /// Bound session identifier.
    pub session_id: Uuid,
    /// Bound user identifier.
    pub user_id: UserId,
    /// Verification timestamp.
    pub verified_at: DateTime<Utc>,
    /// Expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

/// Service managing RFC 6238 TOTP enrollment, replay-protected verification,
/// brute-force rate limiting, and step-up assertion validation.
#[derive(Debug)]
pub struct TotpService {
    config: Arc<ServerConfig>,
    store: Arc<dyn IdentityStore>,
    clock: Arc<dyn Clock>,
    cipher: TotpSeedCipher,
}

impl TotpService {
    /// Constructs a new [`TotpService`] deriving its AES-256-GCM seed encryption
    /// subkey from `config.totp_encryption_key`.
    pub fn new(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let cipher = TotpSeedCipher::from_master_key(&config.totp_encryption_key)?;
        Ok(Self {
            config,
            store,
            clock,
            cipher,
        })
    }

    /// Generates a new RFC 6238 TOTP secret, encrypts it at rest bound to
    /// `user_id`, atomically stores a pending enrollment bound to `session_id`
    /// and `expected_credentials_version` with a short confirmation TTL, and
    /// returns the one-time `otpauth://` URI payload.
    pub async fn begin_enrollment(
        &self,
        user_id: &UserId,
        username: &str,
        session_id: Uuid,
        expected_credentials_version: i64,
    ) -> Result<TotpEnrollmentPayload, ServerError> {
        if let Some(existing) = self.store.find_totp_enrollment(user_id).await?
            && existing.confirmed
        {
            return Err(ServerError::Conflict {
                code: "TOTP_ALREADY_ENROLLED",
                message: "TOTP MFA is already enrolled and confirmed for this account".to_owned(),
            });
        }

        let mut raw_seed = Zeroizing::new(vec![0u8; TOTP_SEED_BYTES]);
        OsRng.fill_bytes(raw_seed.as_mut_slice());

        let totp = build_totp(raw_seed.as_slice(), &self.config.totp_issuer, username)?;
        let otpauth_uri = totp.get_url();
        let secret_base32 = totp.get_secret_base32();

        let encrypted = self.cipher.encrypt_seed(user_id, raw_seed.as_slice())?;
        let now = self.clock.now();
        let pending_expires_at =
            Some(now + TimeDelta::seconds(self.config.totp_pending_enrollment_ttl_secs));

        let record = TotpEnrollmentRecord {
            user_id: user_id.clone(),
            encrypted_seed: encrypted.ciphertext,
            seed_nonce: encrypted.nonce,
            key_version: encrypted.key_version,
            enrollment_generation: 1,
            confirmed: false,
            last_used_time_step: None,
            failed_attempts: 0,
            window_started_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
            confirmed_at: None,
            enrolled_by_session_id: Some(session_id),
            pending_expires_at,
        };
        let enrollment_generation = self
            .store
            .upsert_totp_enrollment(record, expected_credentials_version, now)
            .await?;

        tracing::info!(
            user_id = %user_id,
            session_id = %session_id,
            enrollment_generation,
            "initiated TOTP enrollment"
        );

        Ok(TotpEnrollmentPayload {
            otpauth_uri,
            secret_base32,
            issuer: self.config.totp_issuer.clone(),
            account_name: username.to_owned(),
            digits: TOTP_DIGITS,
            period_seconds: TOTP_PERIOD_SECS,
            algorithm: "SHA1".to_owned(),
        })
    }

    /// Confirms a pending TOTP enrollment by verifying the initiating session binding,
    /// pending TTL, enrollment generation, and a live 6-digit code, recording the
    /// consumed time-step, and issuing a fresh step-up assertion.
    pub async fn confirm_enrollment(
        &self,
        user_id: &UserId,
        username: &str,
        session_id: Uuid,
        code: &SecretString,
    ) -> Result<StepUpAssertionResponse, ServerError> {
        let record = self
            .store
            .find_totp_enrollment(user_id)
            .await?
            .ok_or_else(|| ServerError::BadRequest {
                code: "TOTP_NOT_PENDING",
                message: "no pending TOTP enrollment exists for this account".to_owned(),
            })?;

        if record.confirmed {
            return Err(ServerError::Conflict {
                code: "TOTP_ALREADY_ENROLLED",
                message: "TOTP MFA is already confirmed for this account".to_owned(),
            });
        }

        if record.enrolled_by_session_id != Some(session_id) {
            return Err(ServerError::PolicyDenied {
                code: "TOTP_ENROLLMENT_SESSION_MISMATCH",
                message:
                    "pending TOTP enrollment must be confirmed from the session that initiated it"
                        .to_owned(),
            });
        }

        let now = self.clock.now();
        if record.pending_expires_at.is_none_or(|exp| now >= exp) {
            return Err(ServerError::BadRequest {
                code: "TOTP_ENROLLMENT_EXPIRED",
                message:
                    "pending TOTP enrollment has expired; re-authenticate with current password to enroll"
                        .to_owned(),
            });
        }

        self.verify_code_and_issue_step_up(&record, username, session_id, code, true)
            .await
    }

    /// Verifies an RFC 6238 TOTP code for an enrolled user with time-step
    /// replay protection and brute-force rate limiting, issuing a fresh
    /// session-bound step-up token.
    pub async fn verify_step_up(
        &self,
        user_id: &UserId,
        username: &str,
        session_id: Uuid,
        code: &SecretString,
    ) -> Result<StepUpAssertionResponse, ServerError> {
        let record = self
            .store
            .find_totp_enrollment(user_id)
            .await?
            .ok_or(ServerError::TotpEnrollmentRequired)?;

        if !record.confirmed {
            return Err(ServerError::TotpEnrollmentRequired);
        }

        self.verify_code_and_issue_step_up(&record, username, session_id, code, false)
            .await
    }

    /// Validates a step-up token carried on a sensitive protocol request.
    pub async fn validate_step_up_token(
        &self,
        user_id: &UserId,
        session_id: Uuid,
        raw_step_up_token: Option<&str>,
    ) -> Result<StepUpClaims, ServerError> {
        let enrollment = self.store.find_totp_enrollment(user_id).await?;
        if !enrollment.is_some_and(|rec| rec.confirmed) {
            return Err(ServerError::TotpEnrollmentRequired);
        }

        let Some(token) = raw_step_up_token.filter(|v| !v.trim().is_empty()) else {
            return Err(ServerError::TotpStepUpRequired);
        };

        let token_hash = hash_token(token);
        let record = self
            .store
            .find_step_up_by_token_hash(&token_hash)
            .await?
            .ok_or(ServerError::TotpStepUpInvalid)?;

        if record.user_id != *user_id || record.session_id != session_id {
            return Err(ServerError::TotpStepUpInvalid);
        }

        if record.revoked_at.is_some() {
            return Err(ServerError::TotpStepUpInvalid);
        }

        let now = self.clock.now();
        if now >= record.expires_at {
            return Err(ServerError::TotpStepUpExpired);
        }

        Ok(StepUpClaims {
            assertion_id: record.assertion_id,
            session_id: record.session_id,
            user_id: record.user_id,
            verified_at: record.issued_at,
            expires_at: record.expires_at,
        })
    }

    async fn verify_code_and_issue_step_up(
        &self,
        record: &TotpEnrollmentRecord,
        username: &str,
        session_id: Uuid,
        code: &SecretString,
        confirm: bool,
    ) -> Result<StepUpAssertionResponse, ServerError> {
        let now = self.clock.now();
        ensure_not_rate_limited(record, now)?;

        let matched_step = self.evaluate_code(record, username, code, now)?;
        let Some(time_step) = matched_step else {
            return Err(self
                .handle_failed_totp_attempt(&record.user_id, record.enrollment_generation, now)
                .await?);
        };

        // Monotonic replay check (also enforced atomically in the store).
        if let Some(last_step) = record.last_used_time_step
            && time_step <= last_step
        {
            tracing::warn!(
                user_id = %record.user_id,
                "TOTP verification rejected: time-step replay detected"
            );
            return Err(ServerError::TotpReplayDetected);
        }

        let confirm_session = confirm.then_some(session_id);
        match self
            .store
            .record_totp_success(
                &record.user_id,
                record.enrollment_generation,
                confirm_session,
                time_step,
                confirm,
                now,
            )
            .await?
        {
            TotpCommitOutcome::Accepted => {}
            TotpCommitOutcome::ReplayDetected => {
                tracing::warn!(
                    user_id = %record.user_id,
                    "TOTP verification rejected: concurrent replay detected"
                );
                return Err(ServerError::TotpReplayDetected);
            }
            TotpCommitOutcome::RateLimited { retry_after_secs } => {
                tracing::warn!(
                    user_id = %record.user_id,
                    retry_after_secs,
                    "TOTP verification rejected: locked out during commit"
                );
                return Err(ServerError::TotpRateLimited { retry_after_secs });
            }
            TotpCommitOutcome::EnrollmentChanged => {
                tracing::warn!(
                    user_id = %record.user_id,
                    enrollment_generation = record.enrollment_generation,
                    "TOTP verification rejected: enrollment superseded concurrently"
                );
                return Err(ServerError::Conflict {
                    code: "TOTP_ENROLLMENT_SUPERSEDED",
                    message: "TOTP enrollment was superseded by a newer enrollment; restart confirmation with the latest secret"
                        .to_owned(),
                });
            }
            TotpCommitOutcome::AlreadyConfirmed => {
                return Err(ServerError::Conflict {
                    code: "TOTP_ALREADY_ENROLLED",
                    message: "TOTP MFA is already confirmed for this account".to_owned(),
                });
            }
            TotpCommitOutcome::PendingSessionMismatch => {
                return Err(ServerError::PolicyDenied {
                    code: "TOTP_ENROLLMENT_SESSION_MISMATCH",
                    message:
                        "pending TOTP enrollment must be confirmed from the session that initiated it"
                            .to_owned(),
                });
            }
            TotpCommitOutcome::PendingExpired => {
                return Err(ServerError::BadRequest {
                    code: "TOTP_ENROLLMENT_EXPIRED",
                    message:
                        "pending TOTP enrollment has expired; re-authenticate with current password to enroll"
                            .to_owned(),
                });
            }
        }

        self.issue_step_up_assertion(&record.user_id, session_id, time_step, confirm, now)
            .await
    }

    fn evaluate_code(
        &self,
        record: &TotpEnrollmentRecord,
        username: &str,
        code: &SecretString,
        now: DateTime<Utc>,
    ) -> Result<Option<i64>, ServerError> {
        let trimmed_code = code.expose_secret().trim();
        let format_valid = trimmed_code.len() == TOTP_DIGITS
            && trimmed_code.as_bytes().iter().all(u8::is_ascii_digit);
        if !format_valid {
            return Ok(None);
        }

        let encrypted = EncryptedTotpSeed {
            ciphertext: record.encrypted_seed.clone(),
            nonce: record.seed_nonce,
            key_version: record.key_version,
        };
        let raw_seed = self.cipher.decrypt_seed(&record.user_id, &encrypted)?;

        find_matching_time_step(
            raw_seed.as_slice(),
            &self.config.totp_issuer,
            username,
            trimmed_code,
            now,
        )
    }

    async fn handle_failed_totp_attempt(
        &self,
        user_id: &UserId,
        expected_enrollment_generation: i64,
        now: DateTime<Utc>,
    ) -> Result<ServerError, ServerError> {
        let rl = self
            .store
            .record_totp_failure(
                user_id,
                expected_enrollment_generation,
                now,
                self.config.totp_max_attempts,
                self.config.totp_rate_limit_window_secs,
            )
            .await?;
        Ok(match rl {
            TotpRateLimitState::Locked { retry_after_secs } => {
                tracing::warn!(
                    user_id = %user_id,
                    retry_after_secs,
                    "TOTP verification locked after repeated failures"
                );
                ServerError::TotpRateLimited { retry_after_secs }
            }
            TotpRateLimitState::NotLocked { failed_attempts } => {
                tracing::warn!(
                    user_id = %user_id,
                    failed_attempts,
                    "TOTP verification failed: invalid code"
                );
                ServerError::TotpInvalidCode
            }
            TotpRateLimitState::EnrollmentChanged => {
                tracing::warn!(
                    user_id = %user_id,
                    expected_enrollment_generation,
                    "TOTP failure ignored: enrollment generation superseded concurrently"
                );
                ServerError::Conflict {
                    code: "TOTP_ENROLLMENT_SUPERSEDED",
                    message: "TOTP enrollment was superseded by a newer enrollment; restart confirmation with the latest secret"
                        .to_owned(),
                }
            }
        })
    }

    async fn issue_step_up_assertion(
        &self,
        user_id: &UserId,
        session_id: Uuid,
        time_step: i64,
        confirm: bool,
        now: DateTime<Utc>,
    ) -> Result<StepUpAssertionResponse, ServerError> {
        let step_up_token = generate_opaque_token();
        let expires_at = now + TimeDelta::seconds(self.config.step_up_ttl_secs);
        let assertion = StepUpRecord {
            assertion_id: Uuid::new_v4(),
            session_id,
            user_id: user_id.clone(),
            token_hash: hash_token(step_up_token.expose_secret()),
            verified_time_step: time_step,
            issued_at: now,
            expires_at,
            revoked_at: None,
        };
        self.store.create_step_up_assertion(assertion).await?;

        tracing::info!(
            user_id = %user_id,
            session_id = %session_id,
            confirmed = confirm,
            "TOTP verification succeeded and issued step-up assertion"
        );

        Ok(StepUpAssertionResponse {
            step_up_token: step_up_token.expose_secret().to_owned(),
            expires_in: self.config.step_up_ttl_secs,
            verified_at: now,
            expires_at,
            totp_confirmed: true,
        })
    }
}

fn ensure_not_rate_limited(
    record: &TotpEnrollmentRecord,
    now: DateTime<Utc>,
) -> Result<(), ServerError> {
    if let Some(locked_until) = record.locked_until
        && locked_until > now
    {
        let remaining = (locked_until - now).num_seconds().max(1);
        let retry_after_secs = u64::try_from(remaining).unwrap_or(1);
        tracing::warn!(
            user_id = %record.user_id,
            retry_after_secs,
            "TOTP verification rejected: rate limited"
        );
        return Err(ServerError::TotpRateLimited { retry_after_secs });
    }
    Ok(())
}

/// Evaluates an RFC 6238 TOTP code across `[current_step - skew, current_step + skew]`
/// using constant-time string comparison and returns the matched time-step index.
pub fn find_matching_time_step(
    raw_seed: &[u8],
    issuer: &str,
    username: &str,
    candidate_code: &str,
    now: DateTime<Utc>,
) -> Result<Option<i64>, ServerError> {
    let unix_secs = u64::try_from(now.timestamp())
        .map_err(|_| ServerError::Internal("clock timestamp before Unix epoch".to_owned()))?;
    let current_step = unix_secs / TOTP_PERIOD_SECS;

    let totp = build_totp(raw_seed, issuer, username)?;
    let skew = u64::from(TOTP_SKEW_STEPS);
    let start_step = current_step.saturating_sub(skew);
    let end_step = current_step.saturating_add(skew);

    let mut matched: Option<i64> = None;
    for step in start_step..=end_step {
        let expected = totp.generate(step.saturating_mul(TOTP_PERIOD_SECS));
        if constant_time_str_eq(&expected, candidate_code) {
            let step_i64 = i64::try_from(step)
                .map_err(|_| ServerError::Internal("TOTP time-step overflow".to_owned()))?;
            matched = Some(step_i64);
        }
    }

    Ok(matched)
}

/// Pure RFC 6238 verification helper mapping directly to [`TotpVerification`].
pub fn verify_totp_code(
    raw_seed: &[u8],
    issuer: &str,
    username: &str,
    candidate_code: &str,
    now: DateTime<Utc>,
    last_used_time_step: Option<i64>,
) -> Result<TotpVerification, ServerError> {
    let Some(matched_step) =
        find_matching_time_step(raw_seed, issuer, username, candidate_code, now)?
    else {
        return Ok(TotpVerification::Rejected);
    };
    if let Some(last) = last_used_time_step
        && matched_step <= last
    {
        return Ok(TotpVerification::Rejected);
    }
    Ok(TotpVerification::Verified)
}

fn build_totp(raw_seed: &[u8], issuer: &str, username: &str) -> Result<TOTP, ServerError> {
    TOTP::new(
        Algorithm::SHA1,
        TOTP_DIGITS,
        TOTP_SKEW_STEPS,
        TOTP_PERIOD_SECS,
        raw_seed.to_vec(),
        Some(issuer.to_owned()),
        username.to_owned(),
    )
    .map_err(|err| ServerError::Internal(format!("failed to construct RFC 6238 TOTP: {err}")))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;

    use super::*;

    #[test]
    fn totp_seed_cipher_encrypts_decrypts_and_binds_aad_to_user_id() {
        let master = SecretBytes32::new([0x7a; 32]);
        let cipher = TotpSeedCipher::from_master_key(&master).unwrap();
        let alice = UserId::new("usr_alice").unwrap();
        let bob = UserId::new("usr_bob").unwrap();
        let raw_seed = b"0123456789abcdefghij";

        let encrypted = cipher.encrypt_seed(&alice, raw_seed).unwrap();
        assert_ne!(encrypted.ciphertext, raw_seed);

        let decrypted = cipher.decrypt_seed(&alice, &encrypted).unwrap();
        assert_eq!(decrypted.as_slice(), raw_seed);

        // Transplanting ciphertext to another user must fail AEAD authentication.
        let wrong_user = cipher.decrypt_seed(&bob, &encrypted);
        assert!(wrong_user.is_err());
    }

    #[test]
    fn totp_verification_handles_skew_and_rejects_replay() {
        let raw_seed = b"12345678901234567890";
        let totp = build_totp(raw_seed, "Veil", "alice").unwrap();
        let t0 = Utc.timestamp_opt(1_700_000_010, 0).single().unwrap();
        let step0 = t0.timestamp() / 30;
        let code0 = totp.generate(u64::try_from(step0 * 30).unwrap());

        assert_eq!(
            verify_totp_code(raw_seed, "Veil", "alice", &code0, t0, None).unwrap(),
            TotpVerification::Verified
        );
        // Same time-step replayed must be rejected.
        assert_eq!(
            verify_totp_code(raw_seed, "Veil", "alice", &code0, t0, Some(step0)).unwrap(),
            TotpVerification::Rejected
        );
        // Even 30 seconds later (when step0 is within -1 skew), step0 must still be rejected.
        let t1 = t0 + TimeDelta::seconds(30);
        assert_eq!(
            verify_totp_code(raw_seed, "Veil", "alice", &code0, t1, Some(step0)).unwrap(),
            TotpVerification::Rejected
        );
        // Fresh code for step0 + 1 is accepted.
        let code1 = totp.generate(u64::try_from((step0 + 1) * 30).unwrap());
        assert_eq!(
            verify_totp_code(raw_seed, "Veil", "alice", &code1, t1, Some(step0)).unwrap(),
            TotpVerification::Verified
        );
    }

    #[test]
    fn totp_payload_and_step_up_debug_redact_secrets() {
        let payload = TotpEnrollmentPayload {
            otpauth_uri: "otpauth://totp/Veil:alice?secret=JBSWY3DPEHPK3PXP&issuer=Veil".to_owned(),
            secret_base32: "JBSWY3DPEHPK3PXP".to_owned(),
            issuer: "Veil".to_owned(),
            account_name: "alice".to_owned(),
            digits: 6,
            period_seconds: 30,
            algorithm: "SHA1".to_owned(),
        };
        let rendered = format!("{payload:?}");
        assert!(!rendered.contains("JBSWY3DPEHPK3PXP"));
        assert!(!rendered.contains("otpauth://"));

        let resp = StepUpAssertionResponse {
            step_up_token: "super_secret_step_up_token_123".to_owned(),
            expires_in: 300,
            verified_at: Utc::now(),
            expires_at: Utc::now(),
            totp_confirmed: true,
        };
        let rendered_resp = format!("{resp:?}");
        assert!(!rendered_resp.contains("super_secret_step_up_token_123"));
    }
}
