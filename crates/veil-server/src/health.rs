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
    /// Whether the server is explicitly configured behind a TLS-terminating reverse proxy.
    pub tls_terminated_by_proxy: bool,
}

impl HealthStatus {
    /// Constructs a baseline health status snapshot.
    #[must_use]
    pub fn new(ready: bool) -> Self {
        Self::with_tls_proxy(ready, false)
    }

    /// Constructs a health status snapshot with explicit reverse-proxy TLS state.
    #[must_use]
    pub fn with_tls_proxy(ready: bool, tls_terminated_by_proxy: bool) -> Self {
        Self {
            service: "veil-server".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            ready,
            tls_terminated_by_proxy,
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
        assert!(!status.tls_terminated_by_proxy);
    }
}
