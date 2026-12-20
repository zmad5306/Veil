//! Veil Orchestration and Key Management Server.
//!
//! Manages user accounts, mandatory RFC 6238 TOTP MFA, RBAC/ABAC authorization
//! policies, tamper-evident audit chains, and client-wrapped cryptographic key
//! envelopes backed by PostgreSQL.
//! By design, the server never handles plaintext documents or unwrapped symmetric keys.

#![forbid(unsafe_code)]

pub mod audit;
pub mod audit_checkpoint;
pub mod auth;
pub mod capability;
pub mod config;
pub mod dpop;
pub mod error;
pub mod health;
pub mod http;
pub mod keys;
pub mod policy;
pub mod secret;
pub mod signed_rosters;
pub mod store;
pub mod totp;

pub use audit::{
    AuditChainViolation, AuditLogEntry, GENESIS_AUDIT_HASH, NewAuditEvent,
    compute_audit_entry_hash, truncate_to_micros, verify_audit_chain, verify_audit_chain_segment,
};
pub use audit_checkpoint::{
    AUDIT_ANCHOR_CONFLICT_CODE, AUDIT_ANCHORING_UNAVAILABLE_CODE, AUDIT_ROLLBACK_DETECTED_CODE,
    AuditCheckpointAnchorError, AuditCheckpointAnchorReceipt, AuditCheckpointCoordinator,
    AuditCheckpointDto, AuditCheckpointFlushReport, AuditCheckpointRecord, AuditCheckpointSigner,
    AuditCheckpointSink, AuditCheckpointSnapshot, AuditCheckpointSnapshotResponse,
    AuditRollbackDetected, CompositeAuditCheckpointSink,
    DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT, DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
    MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT, MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
    S3ObjectLockAuditCheckpointSink, WitnessWebhookAuditCheckpointSink,
    build_audit_checkpoint_sink_from_config, spawn_audit_checkpoint_worker,
    verify_audit_checkpoint_snapshot_against_anchor,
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
pub use config::{
    Argon2Config, AuditCheckpointS3Config, AuditCheckpointWitnessConfig,
    DEFAULT_AUDIT_CHECKPOINT_GRACE_SECS, DEFAULT_AUDIT_CHECKPOINT_INTERVAL_EVENTS,
    DEFAULT_AUDIT_CHECKPOINT_INTERVAL_SECS, DEFAULT_AUDIT_CHECKPOINT_KEY_ID,
    DEFAULT_AUDIT_CHECKPOINT_S3_RETENTION_DAYS, DEFAULT_DPOP_MAX_SKEW_SECS,
    DEFAULT_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS, DEFAULT_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS,
    MAX_DPOP_MAX_SKEW_SECS, MIN_DPOP_MAX_SKEW_SECS, S3ObjectLockMode, ServerConfig, TlsConfig,
};
pub use dpop::{
    DEFAULT_DPOP_MAX_BODY_BYTES, DEFAULT_MAX_DPOP_NONCES, DEVICE_ID_HEADER, DPOP_HEADER,
    DpopNonceStore, InMemoryDpopNonceStore, VerifiedDevicePop, ensure_unique_auth_and_dpop_headers,
    require_device_pop, require_device_pop_for_identity_roster,
};
pub use error::{ErrorBody, ErrorEnvelope, ServerError};
pub use health::HealthStatus;
pub use http::{API_ROUTES, AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router};
pub use keys::{
    AccountRevocationResult, DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord,
    DeviceRevocationResult, DeviceTrustPosture, ED25519_PUBLIC_KEY_LEN, EpochWrapPosture,
    HardwareIsolationPosture, KeyRotationResult, MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN,
    OpaqueResourceRecord, RegisteredDeviceKey, UserKeyRevocationResult,
    WKEK_STALE_REASON_ACCOUNT_REVOKED, WKEK_STALE_REASON_DEVICE_REVOKED,
    WKEK_STALE_REASON_ENVELOPE_REVOKED, WKEK_STALE_REASON_MEMBER_ROLE_REVOKED, WkekEpochStatus,
    WorkspaceWkekEpochState, WorkspaceWrappedDekRecord, WrappedEnvelopeStatus,
    WrappedKeyEnvelopeRecord, decode_and_validate_ed25519_b64,
    decode_and_validate_kem_ciphertext_b64, decode_and_validate_mlkem768_b64,
    decode_and_validate_x25519_b64, is_canonical_wkek_stale_reason, parse_cipher_suite_input,
    parse_device_algorithm_input, parse_symmetric_wrap_algorithm_input, parse_wrap_algorithm_input,
    public_key_fingerprint_hex, validate_classification_tags, validate_device_record,
    validate_ed25519_public_key, validate_envelope_device_algorithm_compatibility,
    validate_mlkem768_public_key, validate_opaque_resource_wkek_state,
    validate_workspace_wrapped_dek, validate_wrapped_envelope, validate_x25519_public_key,
};
pub use policy::{
    AbacCondition, AbacEffect, AbacRule, AccessMode, CapabilityConstraints, EvaluationContext,
    IpCidr, PolicyAction, PolicyDecision, PolicyEvaluationResult, PolicyPrincipal, PolicyScope,
    PolicyScopeKind, UtcTimeWindow, UtcWeekday, WorkspaceRole, WorkspaceRoleAssignment,
    evaluate_editor_team_pool_rotation_policy, evaluate_policy,
};
pub use secret::{SecretBytes32, SecretString};
pub use signed_rosters::{
    AccountRootIdentityRecord, AccountRootIdentitySummaryDto, AppendDeviceRosterRequest,
    AppendDeviceRosterResult, AppendWorkspaceAuthorityRequest, AppendWorkspaceAuthorityResult,
    DeviceRosterEntryDto, DeviceRosterEntryInput, DeviceRosterStatementDto,
    DeviceRosterStatementInput, DeviceRosterStatementRecord, PendingApprovalRecoveryContext,
    RegisterAccountRootRequest, RegisterAccountRootResult, ResetAccountRootRequest,
    ResetAccountRootResult, WkekCommitmentSubmission, WkekEpochCommitmentDto,
    WkekEpochCommitmentInput, WkekEpochCommitmentRecord, WorkspaceAuthorityMemberDto,
    WorkspaceAuthorityMemberInput, WorkspaceAuthorityStatementDto,
    WorkspaceAuthorityStatementInput, WorkspaceAuthorityStatementRecord,
};
pub use store::{
    AccountDpopDeviceSummary, AcquireEditLeaseResult, AtomicRoleAssignmentRequest,
    AtomicRoleRevocationRequest, AuditStore, Clock, DEFAULT_DEVICE_LIST_LIMIT,
    DEFAULT_EDIT_LEASE_LIST_LIMIT, DeviceListPage, DocumentEditLeaseRecord, EditLeaseView,
    IdentityStore, InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore,
    InMemoryPolicyStore, KeyVaultStore, MAX_DEVICE_LIST_LIMIT, MAX_EDIT_LEASE_LIST_LIMIT,
    PasswordRotation, PolicyStore, PostgresAuditStore, PostgresDpopNonceStore,
    PostgresExchangeSessionStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore, ReleaseEditLeaseResult, SessionCreationLimits, SystemClock, TestClock,
    TotpCommitOutcome, WorkspaceEditLeaseList,
};
pub use totp::{
    EncryptedTotpSeed, StepUpAssertionResponse, StepUpClaims, TotpEnrollmentPayload,
    TotpSeedCipher, TotpService, TotpVerification,
};
