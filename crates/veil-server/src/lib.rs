//! Veil Orchestration and Key Management Server.
//!
//! Manages user accounts, mandatory RFC 6238 TOTP MFA, RBAC/ABAC authorization
//! policies, and client-wrapped cryptographic key envelopes backed by PostgreSQL.
//! By design, the server never handles plaintext documents or unwrapped symmetric keys.

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod error;
pub mod health;
pub mod http;
pub mod keys;
pub mod policy;
pub mod secret;
pub mod store;
pub mod totp;

pub use auth::{
    AccountRole, AccountStatus, AccountSummary, AuthService, CredentialRotationResult,
    IssuedSession, SessionClaims,
};
pub use config::{Argon2Config, ServerConfig, TlsConfig};
pub use error::{ErrorBody, ErrorEnvelope, ServerError};
pub use health::HealthStatus;
pub use http::{AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router};
pub use keys::{DeviceKeyStatus, RegisteredDeviceKey};
pub use policy::PolicyDecision;
pub use secret::{SecretBytes32, SecretString};
pub use store::{
    Clock, IdentityStore, InMemoryIdentityStore, PostgresIdentityStore, SystemClock, TestClock,
    TotpCommitOutcome,
};
pub use totp::{
    EncryptedTotpSeed, StepUpAssertionResponse, StepUpClaims, TotpEnrollmentPayload,
    TotpSeedCipher, TotpService, TotpVerification,
};
