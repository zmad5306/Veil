//! Cross-platform client environment configuration aligned with the isolated Docker dev stack.

use std::path::PathBuf;

/// Default local Orchestration Server endpoint for isolated local development.
pub const DEFAULT_DEV_SERVER_URL: &str = "http://127.0.0.1:8443";

/// Default local Nextcloud `WebDAV` endpoint for isolated local development.
pub const DEFAULT_DEV_NEXTCLOUD_URL: &str = "http://127.0.0.1:8088";

/// Cross-platform client connection and storage configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEnvironmentConfig {
    /// Base URL of the Veil Orchestration Server.
    pub server_url: String,
    /// Base URL of the Nextcloud storage backend (`WebDAV` fallback / local dev Docker instance).
    pub nextcloud_url: String,
    /// Optional path to a local Nextcloud sync directory.
    pub nextcloud_sync_dir: Option<PathBuf>,
}

impl Default for ClientEnvironmentConfig {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_DEV_SERVER_URL.to_owned(),
            nextcloud_url: DEFAULT_DEV_NEXTCLOUD_URL.to_owned(),
            nextcloud_sync_dir: None,
        }
    }
}

impl ClientEnvironmentConfig {
    /// Builds configuration from standard `VEIL_*` environment variables, falling
    /// back to isolated loopback development defaults when unset.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Builds configuration using a custom lookup closure for deterministic unit testing.
    #[must_use]
    pub fn from_lookup<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        let defaults = Self::default();
        let server_url = lookup("VEIL_SERVER_URL")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(defaults.server_url);
        let nextcloud_url = lookup("VEIL_NEXTCLOUD_URL")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(defaults.nextcloud_url);
        let nextcloud_sync_dir = lookup("VEIL_NEXTCLOUD_SYNC_DIR")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);

        Self {
            server_url,
            nextcloud_url,
            nextcloud_sync_dir,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_use_isolated_loopback_endpoints() {
        let cfg = ClientEnvironmentConfig::from_lookup(|_| None);
        assert_eq!(cfg.server_url, DEFAULT_DEV_SERVER_URL);
        assert_eq!(cfg.nextcloud_url, DEFAULT_DEV_NEXTCLOUD_URL);
        assert!(cfg.nextcloud_sync_dir.is_none());
    }

    #[test]
    fn lookup_overrides_defaults_cleanly() {
        let cfg = ClientEnvironmentConfig::from_lookup(|key| match key {
            "VEIL_SERVER_URL" => Some("http://127.0.0.1:9443".to_owned()),
            "VEIL_NEXTCLOUD_URL" => Some("http://127.0.0.1:18088".to_owned()),
            "VEIL_NEXTCLOUD_SYNC_DIR" => Some(".dev-data/nextcloud-sync".to_owned()),
            _ => None,
        });
        assert_eq!(cfg.server_url, "http://127.0.0.1:9443");
        assert_eq!(cfg.nextcloud_url, "http://127.0.0.1:18088");
        assert_eq!(
            cfg.nextcloud_sync_dir,
            Some(PathBuf::from(".dev-data/nextcloud-sync"))
        );
    }
}
