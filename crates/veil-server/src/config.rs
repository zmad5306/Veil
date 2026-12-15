//! Orchestration Server configuration with secret-safe debug formatting and
//! fail-closed TLS transport posture validation.

use core::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use veil_core::CoreError;

use crate::policy::IpCidr;
use crate::secret::{SecretBytes32, SecretString};

/// Default loopback bind address for isolated local development.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8443";

/// Default local Docker PostgreSQL connection string for isolated development.
pub const DEFAULT_DEV_DATABASE_URL: &str = "postgres://veil:veil_dev_db_pass@127.0.0.1:15432/veil";

/// Dev-only fallback key for encrypting TOTP seeds in local isolated dev stacks.
/// Production deployments MUST supply `VEIL_TOTP_ENCRYPTION_KEY`.
pub const DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX: &str =
    "7665696c5f6465765f746f74705f6b65795f646f5f6e6f745f7573655f70726f";

/// Default TOTP issuer name embedded in `otpauth://` provisioning URIs.
pub const DEFAULT_TOTP_ISSUER: &str = "Veil";

/// Default short-lived access token lifetime (15 minutes).
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = 900;

/// Default refresh token lifetime (24 hours).
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: i64 = 86_400;

/// Default TOTP step-up assertion freshness window (5 minutes).
pub const DEFAULT_STEP_UP_TTL_SECS: i64 = 300;

/// Default maximum consecutive failed TOTP verification attempts per window.
pub const DEFAULT_TOTP_MAX_ATTEMPTS: u32 = 5;

/// Default TOTP brute-force rate-limit window and lockout duration (5 minutes).
pub const DEFAULT_TOTP_RATE_LIMIT_WINDOW_SECS: i64 = 300;

/// Default Ed25519 signed capability claim lifetime (5 minutes).
pub const DEFAULT_CAPABILITY_CLAIM_TTL_SECS: i64 = 300;

/// Default ephemeral key-exchange retrieval session lifetime (60 seconds).
pub const DEFAULT_EXCHANGE_SESSION_TTL_SECS: i64 = 60;

/// Default maximum concurrent `Argon2id` hash/verify worker operations.
pub const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 4;

/// Default maximum requests permitted to wait in the `Argon2id` admission queue
/// before failing fast with HTTP `429 Too Many Requests`.
pub const DEFAULT_ARGON2_MAX_QUEUE_WAITERS: usize = 16;

/// Default maximum wait time in milliseconds for an `Argon2id` semaphore permit.
pub const DEFAULT_ARGON2_QUEUE_WAIT_MS: u64 = 250;

/// Default per-source rate-limit ceiling for password-verifying authentication
/// endpoints (`/v1/auth/login`, `/v1/auth/register`, `/v1/admin/bootstrap`,
/// `/v1/auth/rotate-credentials`, `/v1/auth/totp/enroll`) per window.
pub const DEFAULT_AUTH_RATE_LIMIT_MAX_REQUESTS: u32 = 30;

/// Default per-source authentication rate-limit window duration in seconds.
pub const DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS: i64 = 60;

/// Default per-(user, device) rate-limit ceiling for document edit-lease endpoints per window.
/// Generous enough for ~45s heartbeats across multiple tabs plus Workspace Hub presence polling.
pub const DEFAULT_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS: u32 = 120;

/// Default per-(user, device) edit-lease rate-limit window duration in seconds.
pub const DEFAULT_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS: i64 = 60;

/// Maximum permitted duration in seconds (365 days) for configured TTL and
/// rate-limit window environment variables so `chrono::TimeDelta` and
/// `DateTime<Utc>` arithmetic cannot overflow or panic at runtime.
pub const MAX_CONFIG_DURATION_SECS: i64 = 365 * 86_400;

/// Default pending TOTP enrollment confirmation deadline in seconds (10 minutes).
pub const DEFAULT_TOTP_PENDING_ENROLLMENT_TTL_SECS: i64 = 600;

/// Default maximum concurrent active (unrevoked, unexpired) sessions per user.
pub const DEFAULT_MAX_ACTIVE_SESSIONS_PER_USER: usize = 16;

/// Default maximum total retained session rows (active + inactive) per user.
pub const DEFAULT_MAX_RETAINED_SESSIONS_PER_USER: usize = 64;

/// Default maximum registered device keys permitted per user account.
pub const DEFAULT_MAX_DEVICES_PER_USER: usize = 64;

/// Default maximum tracked ephemeral key-exchange sessions across the store.
pub const DEFAULT_MAX_EXCHANGE_SESSIONS: usize = crate::capability::MAX_CACHED_EXCHANGE_SESSIONS;

/// Default maximum concurrent active ephemeral key-exchange sessions per user.
pub const DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER: usize =
    crate::capability::DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER;

/// Default per-principal burst of denied-request audit events per window before throttling.
pub const DEFAULT_AUDIT_DENIAL_BURST: u32 = 10;

/// Default denied-request audit throttle window duration in seconds.
pub const DEFAULT_AUDIT_DENIAL_WINDOW_SECS: i64 = 60;

/// Default maximum allowed per-request `DPoP` clock skew in seconds (ADR-005 §3.3.2).
pub const DEFAULT_DPOP_MAX_SKEW_SECS: i64 = 60;

/// Minimum allowed `VEIL_DPOP_MAX_SKEW_SECS` value after clamping (ADR-005 §3.3.2).
pub const MIN_DPOP_MAX_SKEW_SECS: i64 = 15;

/// Maximum allowed `VEIL_DPOP_MAX_SKEW_SECS` value after clamping (ADR-005 §3.3.2).
pub const MAX_DPOP_MAX_SKEW_SECS: i64 = 300;

/// OWASP-aligned memory-hard Argon2id parameters for password hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Config {
    /// Memory cost in KiB (default: 19,456 KiB = 19 MiB per OWASP recommendations).
    pub memory_kib: u32,
    /// Number of iterations (`t_cost`, default: 2).
    pub iterations: u32,
    /// Degree of parallelism (`p_cost`, default: 1).
    pub parallelism: u32,
}

impl Default for Argon2Config {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl Argon2Config {
    /// Fast Argon2id parameters strictly intended for deterministic unit and
    /// integration test suites.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            memory_kib: 1_024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// TLS certificate and private key paths for transport-layer security readiness.
#[derive(Clone, PartialEq, Eq)]
pub struct TlsConfig {
    /// Path to PEM-encoded TLS server certificate chain.
    pub cert_path: PathBuf,
    /// Path to PEM-encoded TLS private key.
    pub key_path: PathBuf,
}

impl TlsConfig {
    /// Verifies that both configured TLS certificate and key paths exist and
    /// are non-empty files.
    pub fn validate_files(&self) -> Result<(), CoreError> {
        let cert_meta = std::fs::metadata(&self.cert_path).map_err(|err| {
            CoreError::InvalidConfig(format!(
                "unable to read VEIL_TLS_CERT_PATH `{}`: {err}",
                self.cert_path.display()
            ))
        })?;
        if !cert_meta.is_file() || cert_meta.len() == 0 {
            return Err(CoreError::InvalidConfig(format!(
                "VEIL_TLS_CERT_PATH `{}` must be a non-empty file",
                self.cert_path.display()
            )));
        }

        let key_meta = std::fs::metadata(&self.key_path).map_err(|err| {
            CoreError::InvalidConfig(format!(
                "unable to read VEIL_TLS_KEY_PATH `{}`: {err}",
                self.key_path.display()
            ))
        })?;
        if !key_meta.is_file() || key_meta.len() == 0 {
            return Err(CoreError::InvalidConfig(format!(
                "VEIL_TLS_KEY_PATH `{}` must be a non-empty file",
                self.key_path.display()
            )));
        }

        Ok(())
    }
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("cert_path", &self.cert_path)
            .field("key_path", &"[REDACTED]")
            .finish()
    }
}

/// Runtime configuration for `veil-server`.
#[derive(Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ServerConfig {
    /// Socket address on which the orchestration API listens.
    pub bind_addr: SocketAddr,
    /// PostgreSQL connection string for identity, policy, and wrapped-key persistence.
    pub database_url: String,
    /// 256-bit master key used to derive the AES-256-GCM TOTP seed encryption key.
    pub totp_encryption_key: SecretBytes32,
    /// Whether `totp_encryption_key` fell back to the dev-only default key.
    pub using_dev_totp_key: bool,
    /// Issuer name shown in `otpauth://` TOTP provisioning URIs.
    pub totp_issuer: String,
    /// Short-lived access token TTL in seconds.
    pub access_token_ttl_secs: i64,
    /// Refresh token TTL in seconds.
    pub refresh_token_ttl_secs: i64,
    /// Fresh TOTP step-up assertion TTL in seconds.
    pub step_up_ttl_secs: i64,
    /// Maximum failed TOTP attempts before temporary lockout.
    pub totp_max_attempts: u32,
    /// Rate-limit window / lockout duration for TOTP attempts in seconds.
    pub totp_rate_limit_window_secs: i64,
    /// Optional bootstrap secret enabling initial admin account provisioning.
    pub admin_bootstrap_token: Option<SecretString>,
    /// Optional TLS certificate/key paths (currently rejected fail-closed until
    /// an in-process TLS acceptor is wired).
    pub tls: Option<TlsConfig>,
    /// Explicitly declares that a TLS-terminating reverse proxy fronts this server,
    /// enabling `Strict-Transport-Security` response headers and trusted-proxy IP forwarding.
    pub behind_tls_proxy: bool,
    /// Explicit allowlist of reverse-proxy peer CIDRs whose `X-Forwarded-For` / `X-Real-IP`
    /// headers are trusted when `behind_tls_proxy` is enabled (defaults to loopback
    /// `127.0.0.1/32, ::1/128`).
    pub trusted_proxy_cidrs: Vec<IpCidr>,
    /// Optional 256-bit Ed25519 seed for signing capability claims (`VEIL_CAPABILITY_SIGNING_KEY`).
    /// When `None`, the server generates a fresh ephemeral Ed25519 keypair at startup.
    pub capability_signing_key: Option<SecretBytes32>,
    /// Default lifetime in seconds for Ed25519 signed capability claims.
    pub capability_claim_ttl_secs: i64,
    /// Short-lived TTL in seconds for ephemeral key-exchange retrieval sessions.
    pub exchange_session_ttl_secs: i64,
    /// When `true` (`VEIL_REQUIRE_PQ_HYBRID_KEM`), rejects classical-only `x25519` device
    /// enrollments and classical-only `x25519-*` envelope writes/rotations fail-closed with
    /// HTTP `400 PQ_HYBRID_KEM_REQUIRED`. Defaults to `false` for backward-compatible rolling
    /// migration.
    pub require_pq_hybrid_kem: bool,
    /// When `true` (`VEIL_REQUIRE_DEVICE_POP`), requires Ed25519 per-request `DPoP` proofs
    /// (`X-Veil-Device-Id` + `X-Veil-DPoP`) on all sensitive routes and Ed25519 self-PoP on
    /// `POST /v1/devices/enroll`. Defaults to `false` for ADR-005 §4.2 Phase 1/2 rollout
    /// (with the Phase 2 one-way ratchet enforced unconditionally once upgraded).
    pub require_device_pop: bool,
    /// Maximum allowed absolute clock skew in seconds for `DPoP` proofs
    /// (`VEIL_DPOP_MAX_SKEW_SECS`, default `60`, clamped to `15..=300`).
    pub dpop_max_skew_secs: i64,
    /// When `true` (`VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION`, default `true`), fails closed
    /// with HTTP `409 WKEK_EPOCH_STALE` on team-pool document creates/rotations and
    /// manifest `/share` writes while the workspace manifest's `wkek_epoch_status` is
    /// `'stale'`, while preserving authorized read access so admins can run `rotate-wkek`.
    pub enforce_stale_wkek_on_revocation: bool,
    /// When `true` (`VEIL_REQUIRE_SIGNED_ROSTERS`, default `false`), locks out legacy
    /// unsigned workspace-level role mutations (`409 SIGNED_AUTHORITY_REQUIRED`), requires
    /// signed `WkekEpochCommitment` records on workspace manifest create/rotate and team-pool
    /// writes (`409 WKEK_COMMITMENT_REQUIRED`), and rejects non-Ed25519 device enrollments.
    pub require_signed_rosters: bool,
    /// Memory-hard `Argon2id` parameters for password hashing.
    pub argon2: Argon2Config,
    /// Maximum concurrent `Argon2id` hash/verify operations (`VEIL_ARGON2_MAX_CONCURRENCY`).
    pub argon2_max_concurrency: usize,
    /// Maximum waiters permitted in the `Argon2id` admission queue (`VEIL_ARGON2_MAX_QUEUE_WAITERS`).
    pub argon2_max_queue_waiters: usize,
    /// Maximum wait duration in milliseconds for an `Argon2id` permit (`VEIL_ARGON2_QUEUE_WAIT_MS`).
    pub argon2_queue_wait_ms: u64,
    /// Per-source authentication rate limit per window (`VEIL_AUTH_RATE_LIMIT_MAX_REQUESTS`).
    pub auth_rate_limit_max_requests: u32,
    /// Per-source authentication rate-limit window in seconds (`VEIL_AUTH_RATE_LIMIT_WINDOW_SECS`).
    pub auth_rate_limit_window_secs: i64,
    /// Per-(user, device) edit-lease rate limit per window (`VEIL_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS`).
    pub edit_lease_rate_limit_max_requests: u32,
    /// Per-(user, device) edit-lease rate-limit window in seconds (`VEIL_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS`).
    pub edit_lease_rate_limit_window_secs: i64,
    /// Pending TOTP enrollment confirmation TTL in seconds (`VEIL_TOTP_PENDING_ENROLLMENT_TTL_SECS`).
    pub totp_pending_enrollment_ttl_secs: i64,
    /// Maximum active (unrevoked, unexpired) sessions per user (`VEIL_MAX_ACTIVE_SESSIONS_PER_USER`).
    pub max_active_sessions_per_user: usize,
    /// Maximum retained session rows per user (`VEIL_MAX_RETAINED_SESSIONS_PER_USER`).
    pub max_retained_sessions_per_user: usize,
    /// Maximum registered device keys per user (`VEIL_MAX_DEVICES_PER_USER`).
    pub max_devices_per_user: usize,
    /// Maximum tracked ephemeral exchange sessions (`VEIL_MAX_EXCHANGE_SESSIONS`).
    pub max_exchange_sessions: usize,
    /// Maximum concurrent active ephemeral exchange sessions per user (`VEIL_MAX_EXCHANGE_SESSIONS_PER_USER`).
    pub max_exchange_sessions_per_user: usize,
    /// Per-principal denied-request audit burst before throttling (`VEIL_AUDIT_DENIAL_BURST`).
    pub audit_denial_burst: u32,
    /// Per-principal denied-request audit throttle window in seconds (`VEIL_AUDIT_DENIAL_WINDOW_SECS`).
    pub audit_denial_window_secs: i64,
}

impl ServerConfig {
    /// Loads server configuration from environment variables.
    pub fn from_env() -> Result<Self, CoreError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Loads server configuration using a custom lookup closure for deterministic tests.
    #[allow(clippy::too_many_lines)]
    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, CoreError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let raw_bind = lookup("VEIL_SERVER_BIND")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_owned());
        let bind_addr = raw_bind.parse::<SocketAddr>().map_err(|err| {
            CoreError::InvalidConfig(format!("invalid VEIL_SERVER_BIND `{raw_bind}`: {err}"))
        })?;

        let database_url = lookup("DATABASE_URL")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_DEV_DATABASE_URL.to_owned());

        let allow_insecure_dev_defaults = parse_bool_flag(
            "VEIL_ALLOW_INSECURE_DEV_DEFAULTS",
            lookup("VEIL_ALLOW_INSECURE_DEV_DEFAULTS").as_deref(),
        )?;

        let dev_default_totp_key = parse_hex_key32(
            "DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX",
            DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX,
        )?;
        let zero_totp_key = SecretBytes32::new([0u8; 32]);

        let (totp_encryption_key, using_dev_totp_key) = if let Some(raw_hex) =
            lookup("VEIL_TOTP_ENCRYPTION_KEY").filter(|v| !v.trim().is_empty())
        {
            let parsed = parse_hex_key32("VEIL_TOTP_ENCRYPTION_KEY", &raw_hex)?;
            let is_insecure_key = parsed == zero_totp_key || parsed == dev_default_totp_key;
            if is_insecure_key && !allow_insecure_dev_defaults {
                return Err(CoreError::InvalidConfig(
                    "VEIL_TOTP_ENCRYPTION_KEY must not be all-zero or the public development default key \
                     (set VEIL_ALLOW_INSECURE_DEV_DEFAULTS=true only for isolated local development)"
                        .to_owned(),
                ));
            }
            (parsed, is_insecure_key)
        } else if allow_insecure_dev_defaults {
            (dev_default_totp_key, true)
        } else {
            return Err(CoreError::InvalidConfig(
                "VEIL_TOTP_ENCRYPTION_KEY must be set to a 64-hex-char (256-bit) key \
                 (or set VEIL_ALLOW_INSECURE_DEV_DEFAULTS=true for isolated local development only)"
                    .to_owned(),
            ));
        };

        let totp_issuer = lookup("VEIL_TOTP_ISSUER")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TOTP_ISSUER.to_owned());

        let access_token_ttl_secs = parse_positive_i64(
            "VEIL_ACCESS_TOKEN_TTL_SECS",
            lookup("VEIL_ACCESS_TOKEN_TTL_SECS").as_deref(),
            DEFAULT_ACCESS_TOKEN_TTL_SECS,
        )?;
        let refresh_token_ttl_secs = parse_positive_i64(
            "VEIL_REFRESH_TOKEN_TTL_SECS",
            lookup("VEIL_REFRESH_TOKEN_TTL_SECS").as_deref(),
            DEFAULT_REFRESH_TOKEN_TTL_SECS,
        )?;
        if refresh_token_ttl_secs < access_token_ttl_secs {
            return Err(CoreError::InvalidConfig(
                "VEIL_REFRESH_TOKEN_TTL_SECS must be >= VEIL_ACCESS_TOKEN_TTL_SECS".to_owned(),
            ));
        }

        let step_up_ttl_secs = parse_positive_i64(
            "VEIL_STEP_UP_TTL_SECS",
            lookup("VEIL_STEP_UP_TTL_SECS").as_deref(),
            DEFAULT_STEP_UP_TTL_SECS,
        )?;
        let totp_max_attempts = parse_positive_u32(
            "VEIL_TOTP_MAX_ATTEMPTS",
            lookup("VEIL_TOTP_MAX_ATTEMPTS").as_deref(),
            DEFAULT_TOTP_MAX_ATTEMPTS,
        )?;
        let totp_rate_limit_window_secs = parse_positive_i64(
            "VEIL_TOTP_RATE_LIMIT_WINDOW_SECS",
            lookup("VEIL_TOTP_RATE_LIMIT_WINDOW_SECS").as_deref(),
            DEFAULT_TOTP_RATE_LIMIT_WINDOW_SECS,
        )?;

        let admin_bootstrap_token = lookup("VEIL_ADMIN_BOOTSTRAP_TOKEN")
            .filter(|v| !v.trim().is_empty())
            .map(SecretString::new);

        let tls = parse_tls_config(lookup("VEIL_TLS_CERT_PATH"), lookup("VEIL_TLS_KEY_PATH"))?;
        let behind_tls_proxy = parse_bool_flag(
            "VEIL_BEHIND_TLS_PROXY",
            lookup("VEIL_BEHIND_TLS_PROXY").as_deref(),
        )?;
        let trusted_proxy_cidrs =
            parse_trusted_proxy_cidrs(lookup("VEIL_TRUSTED_PROXY_CIDRS").as_deref())?;

        let capability_signing_key = lookup("VEIL_CAPABILITY_SIGNING_KEY")
            .filter(|v| !v.trim().is_empty())
            .map(|raw_hex| parse_hex_key32("VEIL_CAPABILITY_SIGNING_KEY", &raw_hex))
            .transpose()?;
        let capability_claim_ttl_secs = parse_positive_i64(
            "VEIL_CAPABILITY_CLAIM_TTL_SECS",
            lookup("VEIL_CAPABILITY_CLAIM_TTL_SECS").as_deref(),
            DEFAULT_CAPABILITY_CLAIM_TTL_SECS,
        )?;
        let exchange_session_ttl_secs = parse_positive_i64(
            "VEIL_EXCHANGE_SESSION_TTL_SECS",
            lookup("VEIL_EXCHANGE_SESSION_TTL_SECS").as_deref(),
            DEFAULT_EXCHANGE_SESSION_TTL_SECS,
        )?;
        let require_pq_hybrid_kem = parse_bool_flag(
            "VEIL_REQUIRE_PQ_HYBRID_KEM",
            lookup("VEIL_REQUIRE_PQ_HYBRID_KEM").as_deref(),
        )?;
        let require_device_pop = parse_bool_flag(
            "VEIL_REQUIRE_DEVICE_POP",
            lookup("VEIL_REQUIRE_DEVICE_POP").as_deref(),
        )?;
        let dpop_max_skew_secs = parse_clamped_positive_i64(
            "VEIL_DPOP_MAX_SKEW_SECS",
            lookup("VEIL_DPOP_MAX_SKEW_SECS").as_deref(),
            DEFAULT_DPOP_MAX_SKEW_SECS,
            MIN_DPOP_MAX_SKEW_SECS,
            MAX_DPOP_MAX_SKEW_SECS,
        )?;
        let enforce_stale_wkek_on_revocation = parse_bool_flag_with_default(
            "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION",
            lookup("VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION").as_deref(),
            true,
        )?;
        let require_signed_rosters = parse_bool_flag(
            "VEIL_REQUIRE_SIGNED_ROSTERS",
            lookup("VEIL_REQUIRE_SIGNED_ROSTERS").as_deref(),
        )?;

        let argon2_max_concurrency = parse_positive_usize(
            "VEIL_ARGON2_MAX_CONCURRENCY",
            lookup("VEIL_ARGON2_MAX_CONCURRENCY").as_deref(),
            DEFAULT_ARGON2_MAX_CONCURRENCY,
        )?;
        let argon2_max_queue_waiters = parse_non_negative_usize(
            "VEIL_ARGON2_MAX_QUEUE_WAITERS",
            lookup("VEIL_ARGON2_MAX_QUEUE_WAITERS").as_deref(),
            DEFAULT_ARGON2_MAX_QUEUE_WAITERS,
        )?;
        let argon2_queue_wait_ms = parse_non_negative_u64(
            "VEIL_ARGON2_QUEUE_WAIT_MS",
            lookup("VEIL_ARGON2_QUEUE_WAIT_MS").as_deref(),
            DEFAULT_ARGON2_QUEUE_WAIT_MS,
        )?;
        let auth_rate_limit_max_requests = parse_positive_u32(
            "VEIL_AUTH_RATE_LIMIT_MAX_REQUESTS",
            lookup("VEIL_AUTH_RATE_LIMIT_MAX_REQUESTS").as_deref(),
            DEFAULT_AUTH_RATE_LIMIT_MAX_REQUESTS,
        )?;
        let auth_rate_limit_window_secs = parse_positive_i64(
            "VEIL_AUTH_RATE_LIMIT_WINDOW_SECS",
            lookup("VEIL_AUTH_RATE_LIMIT_WINDOW_SECS").as_deref(),
            DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS,
        )?;
        let edit_lease_rate_limit_max_requests = parse_positive_u32(
            "VEIL_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS",
            lookup("VEIL_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS").as_deref(),
            DEFAULT_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS,
        )?;
        let edit_lease_rate_limit_window_secs = parse_positive_i64(
            "VEIL_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS",
            lookup("VEIL_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS").as_deref(),
            DEFAULT_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS,
        )?;
        let totp_pending_enrollment_ttl_secs = parse_positive_i64(
            "VEIL_TOTP_PENDING_ENROLLMENT_TTL_SECS",
            lookup("VEIL_TOTP_PENDING_ENROLLMENT_TTL_SECS").as_deref(),
            DEFAULT_TOTP_PENDING_ENROLLMENT_TTL_SECS,
        )?;
        let max_active_sessions_per_user = parse_positive_usize(
            "VEIL_MAX_ACTIVE_SESSIONS_PER_USER",
            lookup("VEIL_MAX_ACTIVE_SESSIONS_PER_USER").as_deref(),
            DEFAULT_MAX_ACTIVE_SESSIONS_PER_USER,
        )?;
        let max_retained_sessions_per_user = parse_positive_usize(
            "VEIL_MAX_RETAINED_SESSIONS_PER_USER",
            lookup("VEIL_MAX_RETAINED_SESSIONS_PER_USER").as_deref(),
            DEFAULT_MAX_RETAINED_SESSIONS_PER_USER,
        )?;
        if max_retained_sessions_per_user < max_active_sessions_per_user {
            return Err(CoreError::InvalidConfig(
                "VEIL_MAX_RETAINED_SESSIONS_PER_USER must be >= VEIL_MAX_ACTIVE_SESSIONS_PER_USER"
                    .to_owned(),
            ));
        }
        let max_devices_per_user = parse_positive_usize(
            "VEIL_MAX_DEVICES_PER_USER",
            lookup("VEIL_MAX_DEVICES_PER_USER").as_deref(),
            DEFAULT_MAX_DEVICES_PER_USER,
        )?;
        let max_exchange_sessions = parse_positive_usize(
            "VEIL_MAX_EXCHANGE_SESSIONS",
            lookup("VEIL_MAX_EXCHANGE_SESSIONS").as_deref(),
            DEFAULT_MAX_EXCHANGE_SESSIONS,
        )?;
        let max_exchange_sessions_per_user = parse_positive_usize(
            "VEIL_MAX_EXCHANGE_SESSIONS_PER_USER",
            lookup("VEIL_MAX_EXCHANGE_SESSIONS_PER_USER").as_deref(),
            DEFAULT_MAX_EXCHANGE_SESSIONS_PER_USER.min(max_exchange_sessions),
        )?
        .min(max_exchange_sessions);
        let audit_denial_burst = parse_positive_u32(
            "VEIL_AUDIT_DENIAL_BURST",
            lookup("VEIL_AUDIT_DENIAL_BURST").as_deref(),
            DEFAULT_AUDIT_DENIAL_BURST,
        )?;
        let audit_denial_window_secs = parse_positive_i64(
            "VEIL_AUDIT_DENIAL_WINDOW_SECS",
            lookup("VEIL_AUDIT_DENIAL_WINDOW_SECS").as_deref(),
            DEFAULT_AUDIT_DENIAL_WINDOW_SECS,
        )?;

        Ok(Self {
            bind_addr,
            database_url,
            totp_encryption_key,
            using_dev_totp_key,
            totp_issuer,
            access_token_ttl_secs,
            refresh_token_ttl_secs,
            step_up_ttl_secs,
            totp_max_attempts,
            totp_rate_limit_window_secs,
            admin_bootstrap_token,
            tls,
            behind_tls_proxy,
            trusted_proxy_cidrs,
            capability_signing_key,
            capability_claim_ttl_secs,
            exchange_session_ttl_secs,
            require_pq_hybrid_kem,
            require_device_pop,
            dpop_max_skew_secs,
            enforce_stale_wkek_on_revocation,
            require_signed_rosters,
            argon2: Argon2Config::default(),
            argon2_max_concurrency,
            argon2_max_queue_waiters,
            argon2_queue_wait_ms,
            auth_rate_limit_max_requests,
            auth_rate_limit_window_secs,
            edit_lease_rate_limit_max_requests,
            edit_lease_rate_limit_window_secs,
            totp_pending_enrollment_ttl_secs,
            max_active_sessions_per_user,
            max_retained_sessions_per_user,
            max_devices_per_user,
            max_exchange_sessions,
            max_exchange_sessions_per_user,
            audit_denial_burst,
            audit_denial_window_secs,
        })
    }

    /// Fails closed if in-process TLS certificate/key paths are configured,
    /// because the current listener binds plaintext TCP and relies on an
    /// external TLS-terminating reverse proxy (`VEIL_BEHIND_TLS_PROXY=true`).
    pub fn ensure_transport_supported(&self) -> Result<(), CoreError> {
        if let Some(tls) = &self.tls {
            tls.validate_files()?;
            return Err(CoreError::InvalidConfig(
                "in-process TLS termination is not yet enabled; refuse to serve plaintext HTTP \
                 with VEIL_TLS_CERT_PATH/VEIL_TLS_KEY_PATH set — terminate TLS at a reverse \
                 proxy with VEIL_BEHIND_TLS_PROXY=true and unset VEIL_TLS_*_PATH"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

fn parse_tls_config(
    raw_cert: Option<String>,
    raw_key: Option<String>,
) -> Result<Option<TlsConfig>, CoreError> {
    match (
        raw_cert.filter(|v| !v.trim().is_empty()),
        raw_key.filter(|v| !v.trim().is_empty()),
    ) {
        (Some(cert), Some(key)) => Ok(Some(TlsConfig {
            cert_path: PathBuf::from(cert),
            key_path: PathBuf::from(key),
        })),
        (None, None) => Ok(None),
        _ => Err(CoreError::InvalidConfig(
            "both VEIL_TLS_CERT_PATH and VEIL_TLS_KEY_PATH must be set together".to_owned(),
        )),
    }
}

fn parse_bool_flag(name: &str, raw: Option<&str>) -> Result<bool, CoreError> {
    parse_bool_flag_with_default(name, raw, false)
}

fn parse_bool_flag_with_default(
    name: &str,
    raw: Option<&str>,
    default: bool,
) -> Result<bool, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(CoreError::InvalidConfig(format!(
            "invalid {name} `{value}`: expected true/false"
        ))),
    }
}

fn parse_hex_key32(name: &str, raw: &str) -> Result<SecretBytes32, CoreError> {
    let trimmed = raw.trim();
    let decoded = hex::decode(trimmed).map_err(|_| {
        CoreError::InvalidConfig(format!("{name} must be 64 hexadecimal characters"))
    })?;
    let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
        CoreError::InvalidConfig(format!("{name} must decode to exactly 32 bytes (256 bits)"))
    })?;
    Ok(SecretBytes32::new(bytes))
}

fn parse_positive_i64(name: &str, raw: Option<&str>, default: i64) -> Result<i64, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    let parsed = value
        .parse::<i64>()
        .map_err(|err| CoreError::InvalidConfig(format!("invalid {name} `{value}`: {err}")))?;
    if parsed <= 0 {
        return Err(CoreError::InvalidConfig(format!(
            "{name} must be a positive integer"
        )));
    }
    if parsed > MAX_CONFIG_DURATION_SECS || chrono::TimeDelta::try_seconds(parsed).is_none() {
        return Err(CoreError::InvalidConfig(format!(
            "{name} must not exceed {MAX_CONFIG_DURATION_SECS} seconds"
        )));
    }
    Ok(parsed)
}

fn parse_clamped_positive_i64(
    name: &str,
    raw: Option<&str>,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default.clamp(min, max));
    };
    let parsed = value
        .parse::<i64>()
        .map_err(|err| CoreError::InvalidConfig(format!("invalid {name} `{value}`: {err}")))?;
    if parsed <= 0 {
        return Err(CoreError::InvalidConfig(format!(
            "{name} must be a positive integer"
        )));
    }
    Ok(parsed.clamp(min, max))
}

fn parse_positive_u32(name: &str, raw: Option<&str>, default: u32) -> Result<u32, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    let parsed = value
        .parse::<u32>()
        .map_err(|err| CoreError::InvalidConfig(format!("invalid {name} `{value}`: {err}")))?;
    if parsed == 0 {
        return Err(CoreError::InvalidConfig(format!(
            "{name} must be a positive integer"
        )));
    }
    Ok(parsed)
}

fn parse_positive_usize(name: &str, raw: Option<&str>, default: usize) -> Result<usize, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    let parsed = value
        .parse::<usize>()
        .map_err(|err| CoreError::InvalidConfig(format!("invalid {name} `{value}`: {err}")))?;
    if parsed == 0 {
        return Err(CoreError::InvalidConfig(format!(
            "{name} must be a positive integer"
        )));
    }
    Ok(parsed)
}

fn parse_non_negative_usize(
    name: &str,
    raw: Option<&str>,
    default: usize,
) -> Result<usize, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    value
        .parse::<usize>()
        .map_err(|err| CoreError::InvalidConfig(format!("invalid {name} `{value}`: {err}")))
}

fn parse_non_negative_u64(name: &str, raw: Option<&str>, default: u64) -> Result<u64, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    value
        .parse::<u64>()
        .map_err(|err| CoreError::InvalidConfig(format!("invalid {name} `{value}`: {err}")))
}

fn default_trusted_proxy_cidrs() -> Vec<IpCidr> {
    vec![
        IpCidr::V4 {
            network: std::net::Ipv4Addr::LOCALHOST,
            prefix_len: 32,
        },
        IpCidr::V6 {
            network: std::net::Ipv6Addr::LOCALHOST,
            prefix_len: 128,
        },
    ]
}

fn parse_trusted_proxy_cidrs(raw: Option<&str>) -> Result<Vec<IpCidr>, CoreError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default_trusted_proxy_cidrs());
    };
    let mut cidrs = Vec::new();
    for entry in value.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidConfig(
                "VEIL_TRUSTED_PROXY_CIDRS must not contain empty CIDR entries".to_owned(),
            ));
        }
        let parsed = trimmed.parse::<IpCidr>().map_err(|err| {
            CoreError::InvalidConfig(format!(
                "invalid VEIL_TRUSTED_PROXY_CIDRS entry `{trimmed}`: {err}"
            ))
        })?;
        let is_wildcard = match parsed {
            IpCidr::V4 { prefix_len, .. } | IpCidr::V6 { prefix_len, .. } => prefix_len == 0,
        };
        if is_wildcard {
            return Err(CoreError::InvalidConfig(format!(
                "VEIL_TRUSTED_PROXY_CIDRS must not contain wildcard CIDR `{trimmed}` (prefix_len == 0)"
            )));
        }
        cidrs.push(parsed);
    }
    if cidrs.is_empty() {
        return Err(CoreError::InvalidConfig(
            "VEIL_TRUSTED_PROXY_CIDRS must specify at least one valid IP or CIDR".to_owned(),
        ));
    }
    Ok(cidrs)
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("database_url", &"[REDACTED]")
            .field("totp_encryption_key", &self.totp_encryption_key)
            .field("using_dev_totp_key", &self.using_dev_totp_key)
            .field("totp_issuer", &self.totp_issuer)
            .field("access_token_ttl_secs", &self.access_token_ttl_secs)
            .field("refresh_token_ttl_secs", &self.refresh_token_ttl_secs)
            .field("step_up_ttl_secs", &self.step_up_ttl_secs)
            .field("totp_max_attempts", &self.totp_max_attempts)
            .field(
                "totp_rate_limit_window_secs",
                &self.totp_rate_limit_window_secs,
            )
            .field("admin_bootstrap_token", &self.admin_bootstrap_token)
            .field("tls", &self.tls)
            .field("behind_tls_proxy", &self.behind_tls_proxy)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .field("capability_signing_key", &self.capability_signing_key)
            .field("capability_claim_ttl_secs", &self.capability_claim_ttl_secs)
            .field("exchange_session_ttl_secs", &self.exchange_session_ttl_secs)
            .field("require_pq_hybrid_kem", &self.require_pq_hybrid_kem)
            .field("require_device_pop", &self.require_device_pop)
            .field("dpop_max_skew_secs", &self.dpop_max_skew_secs)
            .field(
                "enforce_stale_wkek_on_revocation",
                &self.enforce_stale_wkek_on_revocation,
            )
            .field("require_signed_rosters", &self.require_signed_rosters)
            .field("argon2", &self.argon2)
            .field("argon2_max_concurrency", &self.argon2_max_concurrency)
            .field("argon2_max_queue_waiters", &self.argon2_max_queue_waiters)
            .field("argon2_queue_wait_ms", &self.argon2_queue_wait_ms)
            .field(
                "auth_rate_limit_max_requests",
                &self.auth_rate_limit_max_requests,
            )
            .field(
                "auth_rate_limit_window_secs",
                &self.auth_rate_limit_window_secs,
            )
            .field(
                "edit_lease_rate_limit_max_requests",
                &self.edit_lease_rate_limit_max_requests,
            )
            .field(
                "edit_lease_rate_limit_window_secs",
                &self.edit_lease_rate_limit_window_secs,
            )
            .field(
                "totp_pending_enrollment_ttl_secs",
                &self.totp_pending_enrollment_ttl_secs,
            )
            .field(
                "max_active_sessions_per_user",
                &self.max_active_sessions_per_user,
            )
            .field(
                "max_retained_sessions_per_user",
                &self.max_retained_sessions_per_user,
            )
            .field("max_devices_per_user", &self.max_devices_per_user)
            .field("max_exchange_sessions", &self.max_exchange_sessions)
            .field(
                "max_exchange_sessions_per_user",
                &self.max_exchange_sessions_per_user,
            )
            .field("audit_denial_burst", &self.audit_denial_burst)
            .field("audit_denial_window_secs", &self.audit_denial_window_secs)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_totp_key_hex() -> String {
        "5a".repeat(32)
    }

    fn from_lookup_with_test_key<F>(mut extra: F) -> Result<ServerConfig, CoreError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        ServerConfig::from_lookup(|key| {
            if let Some(val) = extra(key) {
                return Some(val);
            }
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(test_totp_key_hex)
        })
    }

    #[test]
    fn totp_encryption_key_fails_closed_unless_key_or_explicit_dev_opt_in_set() {
        // Missing key without dev opt-in must fail closed.
        let missing = ServerConfig::from_lookup(|_| None);
        assert!(matches!(missing, Err(CoreError::InvalidConfig(_))));

        // Whitespace-only key without dev opt-in must fail closed.
        let blank = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "   ".to_owned())
        });
        assert!(matches!(blank, Err(CoreError::InvalidConfig(_))));

        // Explicit false dev opt-in without key must fail closed.
        let explicit_false = ServerConfig::from_lookup(|key| {
            (key == "VEIL_ALLOW_INSECURE_DEV_DEFAULTS").then(|| "false".to_owned())
        });
        assert!(matches!(explicit_false, Err(CoreError::InvalidConfig(_))));

        // Invalid boolean flag must fail closed.
        let invalid_flag = ServerConfig::from_lookup(|key| {
            (key == "VEIL_ALLOW_INSECURE_DEV_DEFAULTS").then(|| "maybe".to_owned())
        });
        assert!(matches!(invalid_flag, Err(CoreError::InvalidConfig(_))));

        // Explicit opt-in allows dev fallback key and marks using_dev_totp_key = true.
        let dev_opt_in = ServerConfig::from_lookup(|key| {
            (key == "VEIL_ALLOW_INSECURE_DEV_DEFAULTS").then(|| "true".to_owned())
        })
        .unwrap();
        assert!(dev_opt_in.using_dev_totp_key);

        // Explicit valid 64-hex key succeeds without dev opt-in and takes precedence over it.
        let explicit_key = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("aa".repeat(32)),
            "VEIL_ALLOW_INSECURE_DEV_DEFAULTS" => Some("true".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(!explicit_key.using_dev_totp_key);

        // Malformed explicit key MUST STILL fail closed even when dev opt-in is true!
        let malformed_with_dev_flag = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("deadbeef".to_owned()),
            "VEIL_ALLOW_INSECURE_DEV_DEFAULTS" => Some("true".to_owned()),
            _ => None,
        });
        assert!(matches!(
            malformed_with_dev_flag,
            Err(CoreError::InvalidConfig(_))
        ));
    }

    #[test]
    fn argon2_admission_retention_and_audit_throttle_config_parses_defaults_and_rejects_invalid() {
        let cfg = from_lookup_with_test_key(|_| None).unwrap();
        assert_eq!(cfg.argon2_max_concurrency, DEFAULT_ARGON2_MAX_CONCURRENCY);
        assert_eq!(
            cfg.argon2_max_queue_waiters,
            DEFAULT_ARGON2_MAX_QUEUE_WAITERS
        );
        assert_eq!(cfg.argon2_queue_wait_ms, DEFAULT_ARGON2_QUEUE_WAIT_MS);
        assert_eq!(
            cfg.auth_rate_limit_max_requests,
            DEFAULT_AUTH_RATE_LIMIT_MAX_REQUESTS
        );
        assert_eq!(
            cfg.auth_rate_limit_window_secs,
            DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS
        );
        assert_eq!(
            cfg.edit_lease_rate_limit_max_requests,
            DEFAULT_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS
        );
        assert_eq!(
            cfg.edit_lease_rate_limit_window_secs,
            DEFAULT_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS
        );
        assert_eq!(
            cfg.totp_pending_enrollment_ttl_secs,
            DEFAULT_TOTP_PENDING_ENROLLMENT_TTL_SECS
        );
        assert_eq!(
            cfg.max_active_sessions_per_user,
            DEFAULT_MAX_ACTIVE_SESSIONS_PER_USER
        );
        assert_eq!(
            cfg.max_retained_sessions_per_user,
            DEFAULT_MAX_RETAINED_SESSIONS_PER_USER
        );
        assert_eq!(cfg.max_devices_per_user, DEFAULT_MAX_DEVICES_PER_USER);
        assert_eq!(cfg.max_exchange_sessions, DEFAULT_MAX_EXCHANGE_SESSIONS);
        assert_eq!(cfg.audit_denial_burst, DEFAULT_AUDIT_DENIAL_BURST);
        assert_eq!(
            cfg.audit_denial_window_secs,
            DEFAULT_AUDIT_DENIAL_WINDOW_SECS
        );

        // Zero waiters and zero wait timeout are explicitly allowed for immediate try_acquire mode.
        let zero_queue = from_lookup_with_test_key(|key| match key {
            "VEIL_ARGON2_MAX_QUEUE_WAITERS" | "VEIL_ARGON2_QUEUE_WAIT_MS" => Some("0".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(zero_queue.argon2_max_queue_waiters, 0);
        assert_eq!(zero_queue.argon2_queue_wait_ms, 0);

        // Zero must be rejected for strictly positive limits.
        for positive_env in [
            "VEIL_ARGON2_MAX_CONCURRENCY",
            "VEIL_AUTH_RATE_LIMIT_MAX_REQUESTS",
            "VEIL_AUTH_RATE_LIMIT_WINDOW_SECS",
            "VEIL_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS",
            "VEIL_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS",
            "VEIL_TOTP_PENDING_ENROLLMENT_TTL_SECS",
            "VEIL_MAX_ACTIVE_SESSIONS_PER_USER",
            "VEIL_MAX_RETAINED_SESSIONS_PER_USER",
            "VEIL_MAX_DEVICES_PER_USER",
            "VEIL_MAX_EXCHANGE_SESSIONS",
            "VEIL_AUDIT_DENIAL_BURST",
            "VEIL_AUDIT_DENIAL_WINDOW_SECS",
        ] {
            let err =
                from_lookup_with_test_key(|key| (key == positive_env).then(|| "0".to_owned()))
                    .unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidConfig(_)),
                "{positive_env}=0 must fail closed"
            );
        }

        // max_retained < max_active must fail closed.
        let bad_retention = from_lookup_with_test_key(|key| match key {
            "VEIL_MAX_ACTIVE_SESSIONS_PER_USER" => Some("10".to_owned()),
            "VEIL_MAX_RETAINED_SESSIONS_PER_USER" => Some("5".to_owned()),
            _ => None,
        });
        assert!(matches!(bad_retention, Err(CoreError::InvalidConfig(_))));
    }

    #[test]
    fn duration_env_vars_reject_overflowing_and_excessive_values_fail_closed() {
        let max_valid = MAX_CONFIG_DURATION_SECS.to_string();
        let over_max = (MAX_CONFIG_DURATION_SECS + 1).to_string();
        let i64_max = i64::MAX.to_string();

        // Exact upper bound is accepted and never panics chrono::TimeDelta::seconds.
        let at_max = from_lookup_with_test_key(|key| {
            (key == "VEIL_AUTH_RATE_LIMIT_WINDOW_SECS").then(|| max_valid.clone())
        })
        .unwrap();
        assert_eq!(at_max.auth_rate_limit_window_secs, MAX_CONFIG_DURATION_SECS);
        assert!(chrono::TimeDelta::try_seconds(at_max.auth_rate_limit_window_secs).is_some());

        // i64::MAX and MAX_CONFIG_DURATION_SECS + 1 fail closed for every positive-i64 duration var.
        for duration_env in [
            "VEIL_ACCESS_TOKEN_TTL_SECS",
            "VEIL_REFRESH_TOKEN_TTL_SECS",
            "VEIL_STEP_UP_TTL_SECS",
            "VEIL_TOTP_RATE_LIMIT_WINDOW_SECS",
            "VEIL_CAPABILITY_CLAIM_TTL_SECS",
            "VEIL_EXCHANGE_SESSION_TTL_SECS",
            "VEIL_AUTH_RATE_LIMIT_WINDOW_SECS",
            "VEIL_TOTP_PENDING_ENROLLMENT_TTL_SECS",
            "VEIL_AUDIT_DENIAL_WINDOW_SECS",
        ] {
            for bad_val in [&over_max, &i64_max] {
                let err =
                    from_lookup_with_test_key(|key| (key == duration_env).then(|| bad_val.clone()))
                        .unwrap_err();
                assert!(
                    matches!(err, CoreError::InvalidConfig(_)),
                    "{duration_env}={bad_val} must fail closed"
                );
            }
        }
    }

    #[test]
    fn require_pq_hybrid_kem_defaults_false_and_parses_true() {
        let default_cfg = from_lookup_with_test_key(|_| None).unwrap();
        assert!(!default_cfg.require_pq_hybrid_kem);

        let pq_cfg = from_lookup_with_test_key(|key| match key {
            "VEIL_REQUIRE_PQ_HYBRID_KEM" => Some("true".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(pq_cfg.require_pq_hybrid_kem);
        assert!(format!("{pq_cfg:?}").contains("require_pq_hybrid_kem: true"));

        let bad_cfg = from_lookup_with_test_key(|key| match key {
            "VEIL_REQUIRE_PQ_HYBRID_KEM" => Some("maybe".to_owned()),
            _ => None,
        });
        assert!(bad_cfg.is_err());
    }

    #[test]
    fn dpop_config_parses_defaults_clamps_skew_and_rejects_invalid() {
        let default_cfg = from_lookup_with_test_key(|_| None).unwrap();
        assert!(!default_cfg.require_device_pop);
        assert_eq!(default_cfg.dpop_max_skew_secs, DEFAULT_DPOP_MAX_SKEW_SECS);

        let enabled_cfg = from_lookup_with_test_key(|key| match key {
            "VEIL_REQUIRE_DEVICE_POP" => Some("true".to_owned()),
            "VEIL_DPOP_MAX_SKEW_SECS" => Some("120".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(enabled_cfg.require_device_pop);
        assert_eq!(enabled_cfg.dpop_max_skew_secs, 120);
        let debug_str = format!("{enabled_cfg:?}");
        assert!(debug_str.contains("require_device_pop: true"));
        assert!(debug_str.contains("dpop_max_skew_secs: 120"));

        // Values below 15 clamp up to 15; values above 300 clamp down to 300.
        let clamped_low = from_lookup_with_test_key(|key| {
            (key == "VEIL_DPOP_MAX_SKEW_SECS").then(|| "5".to_owned())
        })
        .unwrap();
        assert_eq!(clamped_low.dpop_max_skew_secs, MIN_DPOP_MAX_SKEW_SECS);

        let clamped_high = from_lookup_with_test_key(|key| {
            (key == "VEIL_DPOP_MAX_SKEW_SECS").then(|| "9999".to_owned())
        })
        .unwrap();
        assert_eq!(clamped_high.dpop_max_skew_secs, MAX_DPOP_MAX_SKEW_SECS);

        // Invalid boolean or non-positive / non-integer skew must fail closed.
        for (env_key, bad_val) in [
            ("VEIL_REQUIRE_DEVICE_POP", "sometimes"),
            ("VEIL_DPOP_MAX_SKEW_SECS", "0"),
            ("VEIL_DPOP_MAX_SKEW_SECS", "-10"),
            ("VEIL_DPOP_MAX_SKEW_SECS", "not_a_number"),
        ] {
            let err = from_lookup_with_test_key(|key| (key == env_key).then(|| bad_val.to_owned()))
                .unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidConfig(_)),
                "{env_key}={bad_val} must fail closed"
            );
        }
    }

    #[test]
    fn enforce_stale_wkek_on_revocation_defaults_true_and_parses_explicit_values() {
        let default_cfg = from_lookup_with_test_key(|_| None).unwrap();
        assert!(default_cfg.enforce_stale_wkek_on_revocation);
        assert!(format!("{default_cfg:?}").contains("enforce_stale_wkek_on_revocation: true"));

        let blank_cfg = from_lookup_with_test_key(|key| {
            (key == "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION").then(|| "   ".to_owned())
        })
        .unwrap();
        assert!(blank_cfg.enforce_stale_wkek_on_revocation);

        for disabled_val in ["false", "0", "no", "FALSE", "No"] {
            let cfg = from_lookup_with_test_key(|key| {
                (key == "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION").then(|| disabled_val.to_owned())
            })
            .unwrap();
            assert!(
                !cfg.enforce_stale_wkek_on_revocation,
                "expected `{disabled_val}` to disable enforcement"
            );
            assert!(format!("{cfg:?}").contains("enforce_stale_wkek_on_revocation: false"));
        }

        for enabled_val in ["true", "1", "yes", "TRUE", "Yes"] {
            let cfg = from_lookup_with_test_key(|key| {
                (key == "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION").then(|| enabled_val.to_owned())
            })
            .unwrap();
            assert!(
                cfg.enforce_stale_wkek_on_revocation,
                "expected `{enabled_val}` to enable enforcement"
            );
            assert!(format!("{cfg:?}").contains("enforce_stale_wkek_on_revocation: true"));
        }

        for bad_val in ["maybe", "2", "off", "on", "invalid"] {
            let err = from_lookup_with_test_key(|key| {
                (key == "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION").then(|| bad_val.to_owned())
            })
            .unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidConfig(_)),
                "invalid VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION=`{bad_val}` must fail closed"
            );
        }
    }

    #[test]
    fn server_config_redacts_database_url_in_debug() {
        let cfg = ServerConfig::from_lookup(|key| match key {
            "DATABASE_URL" => {
                Some("postgres://veil:super_secret_pw@127.0.0.1:15432/veil".to_owned())
            }
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("aa".repeat(32)),
            "VEIL_CAPABILITY_SIGNING_KEY" => Some("bb".repeat(32)),
            "VEIL_ADMIN_BOOTSTRAP_TOKEN" => Some("bootstrap_secret_value".to_owned()),
            "VEIL_BEHIND_TLS_PROXY" => Some("true".to_owned()),
            _ => None,
        })
        .unwrap();

        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("super_secret_pw"));
        assert!(!rendered.contains("bootstrap_secret_value"));
        assert!(!rendered.contains(&"aa".repeat(32)));
        assert!(!rendered.contains(&"bb".repeat(32)));
        assert!(!cfg.using_dev_totp_key);
        assert!(cfg.behind_tls_proxy);
        assert!(cfg.capability_signing_key.is_some());
    }

    #[test]
    fn server_config_rejects_malformed_bind_addr() {
        let err = from_lookup_with_test_key(|key| {
            (key == "VEIL_SERVER_BIND").then(|| "not-a-socket-addr".to_owned())
        })
        .unwrap_err();
        assert!(matches!(err, CoreError::InvalidConfig(_)));
    }

    #[test]
    fn server_config_rejects_partial_tls_and_short_totp_key() {
        let partial_tls = from_lookup_with_test_key(|key| {
            (key == "VEIL_TLS_CERT_PATH").then(|| "/tmp/cert.pem".to_owned())
        });
        assert!(matches!(partial_tls, Err(CoreError::InvalidConfig(_))));

        let short_key = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "deadbeef".to_owned())
        });
        assert!(matches!(short_key, Err(CoreError::InvalidConfig(_))));
    }

    #[test]
    fn server_config_fails_closed_when_in_process_tls_paths_are_configured() {
        let cfg = from_lookup_with_test_key(|key| match key {
            "VEIL_TLS_CERT_PATH" => Some("/nonexistent/cert.pem".to_owned()),
            "VEIL_TLS_KEY_PATH" => Some("/nonexistent/key.pem".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(matches!(
            cfg.ensure_transport_supported(),
            Err(CoreError::InvalidConfig(_))
        ));
    }

    #[test]
    fn server_config_parses_trusted_proxy_cidrs_and_rejects_invalid_entries() {
        let default_cfg = from_lookup_with_test_key(|_| None).unwrap();
        assert_eq!(default_cfg.trusted_proxy_cidrs.len(), 2);
        assert!(
            default_cfg
                .trusted_proxy_cidrs
                .iter()
                .any(|c| c.contains(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)))
        );
        assert!(
            default_cfg
                .trusted_proxy_cidrs
                .iter()
                .any(|c| c.contains(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)))
        );

        let multi_cfg = from_lookup_with_test_key(|key| {
            (key == "VEIL_TRUSTED_PROXY_CIDRS")
                .then(|| "127.0.0.1/32, 10.20.0.0/16, fd00::/8".to_owned())
        })
        .unwrap();
        assert_eq!(multi_cfg.trusted_proxy_cidrs.len(), 3);
        assert!(
            multi_cfg
                .trusted_proxy_cidrs
                .iter()
                .any(|c| c.contains(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 1, 5))))
        );

        for bad in [
            "not-a-cidr",
            "127.0.0.1/32,,10.0.0.1",
            "10.0.0.0/33",
            ",",
            "0.0.0.0/0",
            "::/0",
            "127.0.0.1/32, 0.0.0.0/0",
        ] {
            let err = from_lookup_with_test_key(|key| {
                (key == "VEIL_TRUSTED_PROXY_CIDRS").then(|| bad.to_owned())
            })
            .unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidConfig(_)),
                "invalid VEIL_TRUSTED_PROXY_CIDRS `{bad}` must fail closed"
            );
        }
    }

    #[test]
    fn server_config_rejects_all_zero_and_public_dev_totp_keys_without_opt_in() {
        let zero_hex = "00".repeat(32);

        // All-zero key rejected when VEIL_ALLOW_INSECURE_DEV_DEFAULTS is unset or false.
        let err_zero = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some(zero_hex.clone()),
            _ => None,
        })
        .unwrap_err();
        assert!(matches!(err_zero, CoreError::InvalidConfig(_)));

        // Public DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX rejected when opt-in is unset.
        let err_dev = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some(DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX.to_owned()),
            _ => None,
        })
        .unwrap_err();
        assert!(matches!(err_dev, CoreError::InvalidConfig(_)));

        // Allowed only with explicit VEIL_ALLOW_INSECURE_DEV_DEFAULTS=true and flagged as dev key.
        let dev_ok = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some(DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX.to_owned()),
            "VEIL_ALLOW_INSECURE_DEV_DEFAULTS" => Some("true".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(dev_ok.using_dev_totp_key);

        let zero_ok = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some(zero_hex.clone()),
            "VEIL_ALLOW_INSECURE_DEV_DEFAULTS" => Some("true".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(zero_ok.using_dev_totp_key);
    }
}
