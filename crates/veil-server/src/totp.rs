//! Protocol-level Time-based One-Time Password (TOTP) MFA enforcement.
//!
//! Full implementation is delivered in Phase 1 Story #16.

/// Result of verifying a client-supplied TOTP MFA code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpVerification {
    /// Code matched within the permitted clock-skew window and was not replayed.
    Verified,
    /// Code was invalid, expired, or already consumed.
    Rejected,
}
