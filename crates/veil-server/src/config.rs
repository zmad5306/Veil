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
    /// Memory-hard Argon2id parameters for password hashing.
    pub argon2: Argon2Config,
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

        let (totp_encryption_key, using_dev_totp_key) = if let Some(raw_hex) =
            lookup("VEIL_TOTP_ENCRYPTION_KEY").filter(|v| !v.trim().is_empty())
        {
            (
                parse_hex_key32("VEIL_TOTP_ENCRYPTION_KEY", &raw_hex)?,
                false,
            )
        } else {
            (
                parse_hex_key32(
                    "DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX",
                    DEFAULT_DEV_TOTP_ENCRYPTION_KEY_HEX,
                )?,
                true,
            )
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
            argon2: Argon2Config::default(),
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
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(false);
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
    Ok(parsed)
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
            .field("argon2", &self.argon2)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_pq_hybrid_kem_defaults_false_and_parses_true() {
        let default_cfg = ServerConfig::from_lookup(|_| None).unwrap();
        assert!(!default_cfg.require_pq_hybrid_kem);

        let pq_cfg = ServerConfig::from_lookup(|key| match key {
            "VEIL_REQUIRE_PQ_HYBRID_KEM" => Some("true".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(pq_cfg.require_pq_hybrid_kem);
        assert!(format!("{pq_cfg:?}").contains("require_pq_hybrid_kem: true"));

        let bad_cfg = ServerConfig::from_lookup(|key| match key {
            "VEIL_REQUIRE_PQ_HYBRID_KEM" => Some("maybe".to_owned()),
            _ => None,
        });
        assert!(bad_cfg.is_err());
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
        let err = ServerConfig::from_lookup(|key| {
            (key == "VEIL_SERVER_BIND").then(|| "not-a-socket-addr".to_owned())
        })
        .unwrap_err();
        assert!(matches!(err, CoreError::InvalidConfig(_)));
    }

    #[test]
    fn server_config_rejects_partial_tls_and_short_totp_key() {
        let partial_tls = ServerConfig::from_lookup(|key| {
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
        let cfg = ServerConfig::from_lookup(|key| match key {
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
        let default_cfg = ServerConfig::from_lookup(|_| None).unwrap();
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

        let multi_cfg = ServerConfig::from_lookup(|key| {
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
            let err = ServerConfig::from_lookup(|key| {
                (key == "VEIL_TRUSTED_PROXY_CIDRS").then(|| bad.to_owned())
            })
            .unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidConfig(_)),
                "invalid VEIL_TRUSTED_PROXY_CIDRS `{bad}` must fail closed"
            );
        }
    }
}
