//! Veil Orchestration and Key Management Server.
//!
//! Manages user accounts, mandatory RFC 6238 TOTP MFA, RBAC/ABAC authorization
//! policies, tamper-evident audit chains, and client-wrapped cryptographic key
//! envelopes backed by PostgreSQL.
//! By design, the server never handles plaintext documents or unwrapped symmetric keys.

#![forbid(unsafe_code)]

pub mod audit;
pub mod auth;
pub mod capability;
pub mod config;
pub mod error;
pub mod health;
pub mod http;
pub mod keys;
pub mod policy;
pub mod secret;
pub mod store;
pub mod totp;

pub use audit::{
    AuditChainViolation, AuditLogEntry, GENESIS_AUDIT_HASH, NewAuditEvent,
    compute_audit_entry_hash, verify_audit_chain,
};
pub use auth::{
    AccountRole, AccountStatus, AccountSummary, AuthService, CredentialRotationResult,
    IssuedSession, SessionClaims,
};
pub use capability::{
    CAPABILITY_CLAIM_SIGNING_DOMAIN, CAPABILITY_SIGNATURE_ALGORITHM, CapabilityClaimInput,
    CapabilityClaims, CapabilityPublicKeyResponse, CapabilitySigner, CapabilityVerifyingKey,
    EphemeralExchangeSession, ExchangeSessionBinding, ExchangeSessionManager, ExchangeSessionStore,
    MAX_CACHED_EXCHANGE_SESSIONS, SignedCapabilityClaim,
};
pub use config::{Argon2Config, ServerConfig, TlsConfig};
pub use error::{ErrorBody, ErrorEnvelope, ServerError};
pub use health::HealthStatus;
pub use http::{API_ROUTES, AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router};
pub use keys::{
    DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceRevocationResult,
    DeviceTrustPosture, EpochWrapPosture, HardwareIsolationPosture, KeyRotationResult,
    MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN, OpaqueResourceRecord, RegisteredDeviceKey,
    UserKeyRevocationResult, WorkspaceWrappedDekRecord, WrappedEnvelopeStatus,
    WrappedKeyEnvelopeRecord, decode_and_validate_kem_ciphertext_b64,
    decode_and_validate_mlkem768_b64, decode_and_validate_x25519_b64, parse_cipher_suite_input,
    parse_device_algorithm_input, parse_symmetric_wrap_algorithm_input, parse_wrap_algorithm_input,
    public_key_fingerprint_hex, validate_classification_tags, validate_device_record,
    validate_envelope_device_algorithm_compatibility, validate_mlkem768_public_key,
    validate_workspace_wrapped_dek, validate_wrapped_envelope, validate_x25519_public_key,
};
pub use policy::{
    AbacCondition, AbacEffect, AbacRule, AccessMode, CapabilityConstraints, EvaluationContext,
    IpCidr, PolicyAction, PolicyDecision, PolicyEvaluationResult, PolicyPrincipal, PolicyScope,
    PolicyScopeKind, UtcTimeWindow, UtcWeekday, WorkspaceRole, WorkspaceRoleAssignment,
    evaluate_editor_team_pool_rotation_policy, evaluate_policy,
};
pub use secret::{SecretBytes32, SecretString};
pub use store::{
    AtomicRoleAssignmentRequest, AtomicRoleRevocationRequest, AuditStore, Clock,
    DEFAULT_DEVICE_LIST_LIMIT, DeviceListPage, IdentityStore, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore,
    MAX_DEVICE_LIST_LIMIT, PasswordRotation, PolicyStore, PostgresAuditStore,
    PostgresExchangeSessionStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore, SessionCreationLimits, SystemClock, TestClock, TotpCommitOutcome,
};
pub use totp::{
    EncryptedTotpSeed, StepUpAssertionResponse, StepUpClaims, TotpEnrollmentPayload,
    TotpSeedCipher, TotpService, TotpVerification,
};
