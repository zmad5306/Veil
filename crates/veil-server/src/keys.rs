//! Client public-key registry and wrapped-only key envelope vault.
//!
//! Full implementation is delivered in Phase 1 Stories #21 and #22.
//! The server stores only wrapped key envelopes indexed by opaque identifiers
//! and never handles raw document keys or plaintext metadata.

use veil_core::DeviceId;

/// Trust status of a registered client device public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKeyStatus {
    /// Device key is active and eligible to receive wrapped key envelopes.
    Active,
    /// Device key has been revoked and must be excluded from future key distribution.
    Revoked,
}

/// Summary record for a registered client device public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredDeviceKey {
    /// Opaque device identifier.
    pub device_id: DeviceId,
    /// Current trust status of the device key.
    pub status: DeviceKeyStatus,
}
