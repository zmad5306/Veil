//! Server liveness and readiness status primitives.

/// Health summary reported by the Orchestration Server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStatus {
    /// Service name identifier.
    pub service: &'static str,
    /// Crate version string.
    pub version: &'static str,
    /// Whether the server is ready to serve requests.
    pub ready: bool,
}

impl HealthStatus {
    /// Constructs a baseline health status snapshot.
    #[must_use]
    pub const fn new(ready: bool) -> Self {
        Self {
            service: "veil-server",
            version: env!("CARGO_PKG_VERSION"),
            ready,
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
        assert_ne!(status.version, "");
    }
}
