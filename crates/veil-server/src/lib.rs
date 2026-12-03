//! Veil Orchestration and Key Management Server.
//!
//! Manages user accounts, mandatory TOTP MFA, RBAC/ABAC authorization policies,
//! and client-wrapped cryptographic key envelopes backed by PostgreSQL.
//! By design, the server never handles plaintext documents or unwrapped symmetric keys.

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod error;
pub mod health;
pub mod keys;
pub mod policy;
pub mod totp;

pub use auth::{AccountStatus, SessionClaims};
pub use config::ServerConfig;
pub use error::ServerError;
pub use health::HealthStatus;
pub use keys::{DeviceKeyStatus, RegisteredDeviceKey};
pub use policy::PolicyDecision;
pub use totp::TotpVerification;
