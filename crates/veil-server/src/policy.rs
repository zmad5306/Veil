//! Granular RBAC and ABAC policy evaluation engine.
//!
//! Full implementation is delivered in Phase 1 Stories #18 and #19.

/// Deterministic authorization outcome returned by the policy engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Principal is authorized to perform the requested operation.
    Allow,
    /// Principal is denied with an auditable reason code.
    Deny {
        /// Machine-readable reason code (never contains sensitive payload data).
        reason: &'static str,
    },
}
