//! Native user account management, credential hashing, and session lifecycle.
//!
//! Full implementation is delivered in Phase 1 Story #15.

use veil_core::UserId;

/// Account lifecycle state managed by the Orchestration Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    /// Account is active and permitted to authenticate.
    Active,
    /// Account is temporarily suspended; active sessions are invalidated.
    Suspended,
    /// Account is permanently revoked; key envelope retrieval is blocked.
    Revoked,
}

/// Authenticated session identity summary attached to verified server requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionClaims {
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Whether mandatory TOTP MFA verification has been completed for this session.
    pub totp_verified: bool,
}
