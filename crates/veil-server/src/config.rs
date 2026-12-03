//! Orchestration Server configuration with secret-safe debug formatting.

use core::fmt;
use std::net::SocketAddr;

use veil_core::CoreError;

/// Default loopback bind address for isolated local development.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8443";

/// Default local Docker PostgreSQL connection string for isolated development.
pub const DEFAULT_DEV_DATABASE_URL: &str = "postgres://veil:veil_dev_db_pass@127.0.0.1:54329/veil";

/// Runtime configuration for `veil-server`.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Socket address on which the orchestration API listens.
    pub bind_addr: SocketAddr,
    /// PostgreSQL connection string for identity, policy, and wrapped-key persistence.
    pub database_url: String,
}

impl ServerConfig {
    /// Loads server configuration from `VEIL_SERVER_BIND` and `DATABASE_URL`.
    pub fn from_env() -> Result<Self, CoreError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Loads server configuration using a custom lookup closure for deterministic tests.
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

        Ok(Self {
            bind_addr,
            database_url,
        })
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("database_url", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_config_redacts_database_url_in_debug() {
        let cfg = ServerConfig::from_lookup(|key| match key {
            "DATABASE_URL" => {
                Some("postgres://veil:super_secret_pw@127.0.0.1:54329/veil".to_owned())
            }
            _ => None,
        })
        .unwrap();

        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("super_secret_pw"));
    }

    #[test]
    fn server_config_rejects_malformed_bind_addr() {
        let err = ServerConfig::from_lookup(|key| match key {
            "VEIL_SERVER_BIND" => Some("not-a-socket-addr".to_owned()),
            _ => None,
        })
        .unwrap_err();
        assert!(matches!(err, CoreError::InvalidConfig(_)));
    }
}
