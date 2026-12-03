//! Server liveness and readiness status primitives.

use serde::{Deserialize, Serialize};

/// Health summary reported by the Orchestration Server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    /// Service name identifier.
    pub service: String,
    /// Crate version string.
    pub version: String,
    /// Whether the server is ready to serve requests.
    pub ready: bool,
    /// Whether TLS certificate and key paths are configured.
    pub tls_configured: bool,
}

impl HealthStatus {
    /// Constructs a baseline health status snapshot.
    #[must_use]
    pub fn new(ready: bool) -> Self {
        Self::with_tls(ready, false)
    }

    /// Constructs a health status snapshot with explicit TLS readiness state.
    #[must_use]
    pub fn with_tls(ready: bool, tls_configured: bool) -> Self {
        Self {
            service: "veil-server".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            ready,
            tls_configured,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_status_reports_service_and_version() {
        let status = HealthStatus::new(true);
        assert_eq!(status.service, "veil-server");
        assert!(status.ready);
        assert!(!status.version.is_empty());
        assert!(!status.tls_configured);
    }
}
