//! ADR-005 Story 3 (GitHub Issue #184) domain records, wire DTOs, and shared
//! cryptographic verification / reconciliation helpers for:
//! - Per-account root signing identities (`account_root_identities`),
//! - Signed device roster chains (`device_roster_statements`),
//! - Signed workspace authority chains (`workspace_authority_statements`), and
//! - Chained `WKEK` epoch commitments (`workspace_wkek_epoch_commitments`).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use veil_core::crypto::{
    CipherSuite, CryptoError, DEVICE_ROSTER_FORMAT_VERSION, DeviceRosterEntry,
    DeviceRosterStatement, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519Signature,
    Ed25519VerifyingKey, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, RosterDeviceStatus,
    RosterKemAlgorithm, SigningAlgorithm, WKEK_EPOCH_COMMITMENT_FORMAT_VERSION,
    WORKSPACE_AUTHORITY_FORMAT_VERSION, WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture,
    WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement,
    X25519_PUBLIC_KEY_LEN, compute_recipient_devices_hash, decode_device_roster_transcript,
    decode_wkek_epoch_commitment_transcript, decode_workspace_authority_transcript,
    validate_recipient_devices_for_posture,
};
use veil_core::{DeviceId, UserId, WorkspaceId};

use crate::error::ServerError;
use crate::keys::{
    DeviceKeyStatus, DevicePublicKeyRecord, WrappedKeyEnvelopeRecord,
    decode_and_validate_ed25519_b64, decode_and_validate_mlkem768_b64,
    decode_and_validate_x25519_b64,
};
use crate::policy::WorkspaceRole;

const fn default_format_version_one() -> u16 {
    1
}

fn default_ed25519_alg() -> String {
    SigningAlgorithm::Ed25519.as_str().to_owned()
}

// ---------------------------------------------------------------------------
// Persistence Record Structs (1:1 Mirror of Migration 0012 Tables)
// ---------------------------------------------------------------------------

/// Persisted per-account root signing identity (`account_root_identities`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRootIdentityRecord {
    /// Owning user identifier.
    pub user_id: UserId,
    /// Monotonic root key generation (`>= 1`), incremented on break-glass `root/reset`.
    pub root_generation: u64,
    /// 32-byte canonical Ed25519 root verifying key (`RPK_u`).
    pub root_signing_pk_ed25519: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Signing algorithm (`ed25519`, reserved Phase-2 `ed25519-mldsa65`).
    pub signature_algorithm: SigningAlgorithm,
    /// Optional Phase-2 1,952-byte ML-DSA-65 public key (`None` for `ed25519`).
    pub pq_signing_pk: Option<Vec<u8>>,
    /// Latest `roster_seq` in `root_generation` (`0` immediately after `root/reset`).
    pub current_roster_seq: u64,
    /// SHA-256 hash of the latest roster statement (`None` iff `current_roster_seq == 0`).
    pub current_roster_hash: Option<[u8; 32]>,
    /// Initial creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Persisted signed device roster statement (`device_roster_statements`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRosterStatementRecord {
    /// Owning user identifier.
    pub user_id: UserId,
    /// Root signing key generation (`>= 1`).
    pub root_generation: u64,
    /// Strictly monotonic per-generation sequence number (`>= 1`).
    pub roster_seq: u64,
    /// Previous statement hash (`[0; 32]` iff `roster_seq == 1`).
    pub prev_hash: [u8; 32],
    /// Domain-separated SHA-256 hash of `canonical_payload`.
    pub statement_hash: [u8; 32],
    /// Exact big-endian canonical binary transcript signed by `RSK_u`.
    pub canonical_payload: Vec<u8>,
    /// Signing algorithm (`ed25519`, reserved Phase-2 `ed25519-mldsa65`).
    pub signature_algorithm: SigningAlgorithm,
    /// 64-byte Ed25519 signature over `canonical_payload`.
    pub signature: [u8; ED25519_SIGNATURE_LEN],
    /// Optional Phase-2 3,309-byte ML-DSA-65 signature (`None` for `ed25519`).
    pub pq_signature: Option<Vec<u8>>,
    /// Client-signed statement issuance timestamp (UTC seconds).
    pub issued_at: DateTime<Utc>,
    /// Authoritative server recording timestamp.
    pub recorded_at: DateTime<Utc>,
}

impl DeviceRosterStatementRecord {
    /// Decodes the persisted canonical binary payload back into a [`DeviceRosterStatement`].
    pub fn to_statement(&self) -> Result<DeviceRosterStatement, ServerError> {
        decode_device_roster_transcript(
            &self.canonical_payload,
            Ed25519Signature::from_bytes(self.signature),
            self.pq_signature.clone(),
        )
        .map_err(|err| {
            ServerError::Internal(format!(
                "corrupted device_roster_statements canonical_payload: {err}"
            ))
        })
    }
}

/// Persisted signed workspace authority statement (`workspace_authority_statements`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceAuthorityStatementRecord {
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Strictly monotonic per-workspace sequence number (`>= 1`).
    pub authority_seq: u64,
    /// Immutable initial committed `wk_version` pinned at `authority_seq == 1`.
    pub genesis_wk_version: u32,
    /// Previous statement hash (`[0; 32]` iff `authority_seq == 1`).
    pub prev_hash: [u8; 32],
    /// Domain-separated SHA-256 hash of `canonical_payload`.
    pub authority_statement_hash: [u8; 32],
    /// Signing user identifier (`Owner` or `Admin`).
    pub signer_user_id: UserId,
    /// Exact big-endian canonical binary transcript signed by `RSK_signer`.
    pub canonical_payload: Vec<u8>,
    /// Signing algorithm (`ed25519`, reserved Phase-2 `ed25519-mldsa65`).
    pub signature_algorithm: SigningAlgorithm,
    /// 64-byte Ed25519 signature over `canonical_payload`.
    pub signature: [u8; ED25519_SIGNATURE_LEN],
    /// Optional Phase-2 3,309-byte ML-DSA-65 signature (`None` for `ed25519`).
    pub pq_signature: Option<Vec<u8>>,
    /// Client-signed statement issuance timestamp (UTC seconds).
    pub issued_at: DateTime<Utc>,
    /// Authoritative server recording timestamp.
    pub recorded_at: DateTime<Utc>,
}

impl WorkspaceAuthorityStatementRecord {
    /// Decodes the persisted canonical binary payload back into a [`WorkspaceAuthorityStatement`].
    pub fn to_statement(&self) -> Result<WorkspaceAuthorityStatement, ServerError> {
        decode_workspace_authority_transcript(
            &self.canonical_payload,
            Ed25519Signature::from_bytes(self.signature),
            self.pq_signature.clone(),
        )
        .map_err(|err| {
            ServerError::Internal(format!(
                "corrupted workspace_authority_statements canonical_payload: {err}"
            ))
        })
    }
}

/// Persisted chained `WKEK` epoch commitment (`workspace_wkek_epoch_commitments`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WkekEpochCommitmentRecord {
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Committed workspace key version (`>= 1`).
    pub wk_version: u32,
    /// Previous commitment hash (`[0; 32]` iff `wk_version == genesis_wk_version` and 0 prior).
    pub prev_commitment_hash: [u8; 32],
    /// Domain-separated SHA-256 hash of `canonical_payload`.
    pub commitment_hash: [u8; 32],
    /// Referenced workspace authority sequence (`>= 1`).
    pub authority_seq: u64,
    /// Hash of `WorkspaceAuthorityStatement[authority_seq]`.
    pub authority_statement_hash: [u8; 32],
    /// HKDF-SHA256 key confirmation tag binding `WKEK(wk_version)` and `prev_commitment_hash`.
    pub wkek_key_commitment: [u8; 32],
    /// Domain-separated SHA-256 hash of sorted recipient `(user_id, device_id)` keys.
    pub recipient_devices_hash: [u8; 32],
    /// Committed wrap posture (`mixed_classical` or `strict_pq_hybrid`).
    pub wrap_posture: WkekWrapPosture,
    /// Committed payload AEAD suite (`aes-256-gcm` or `chacha20-poly1305`).
    pub payload_cipher_suite: CipherSuite,
    /// Signing user identifier (`Owner` or `Admin`).
    pub signer_user_id: UserId,
    /// Signer's root signing generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer's roster sequence (`0` iff signed by `RSK_signer`; `>= 1` iff signed by `DSK_signer`).
    pub signer_roster_seq: u64,
    /// Signing device ID (`None` iff `signer_roster_seq == 0`; `Some` iff `>= 1`).
    pub signer_device_id: Option<DeviceId>,
    /// Exact big-endian canonical binary transcript.
    pub canonical_payload: Vec<u8>,
    /// Signing algorithm (`ed25519`, reserved Phase-2 `ed25519-mldsa65`).
    pub signature_algorithm: SigningAlgorithm,
    /// 64-byte Ed25519 signature over `canonical_payload`.
    pub signature: [u8; ED25519_SIGNATURE_LEN],
    /// Optional Phase-2 3,309-byte ML-DSA-65 signature (`None` for `ed25519`).
    pub pq_signature: Option<Vec<u8>>,
    /// Client-signed commitment issuance timestamp (UTC seconds).
    pub issued_at: DateTime<Utc>,
    /// Authoritative server recording timestamp.
    pub recorded_at: DateTime<Utc>,
}

impl WkekEpochCommitmentRecord {
    /// Decodes the persisted canonical binary payload back into a [`WkekEpochCommitment`].
    pub fn to_commitment(&self) -> Result<WkekEpochCommitment, ServerError> {
        decode_wkek_epoch_commitment_transcript(
            &self.canonical_payload,
            Ed25519Signature::from_bytes(self.signature),
            self.pq_signature.clone(),
        )
        .map_err(|err| {
            ServerError::Internal(format!(
                "corrupted workspace_wkek_epoch_commitments canonical_payload: {err}"
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// Store Request & Result Structs
// ---------------------------------------------------------------------------

/// Atomic registration request for initial per-account root identity + genesis roster (`[1, 1]`).
#[derive(Debug, Clone)]
pub struct RegisterAccountRootRequest {
    /// Authenticated owning user identifier.
    pub user_id: UserId,
    /// Signing algorithm (`SigningAlgorithm::Ed25519` in Phase 1).
    pub signature_algorithm: SigningAlgorithm,
    /// 32-byte canonical Ed25519 root public key (`RPK_u`).
    pub root_signing_pk_ed25519: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Optional Phase-2 ML-DSA-65 public key (`None` in Phase 1).
    pub pq_signing_pk: Option<Vec<u8>>,
    /// Pre-validated genesis `DeviceRosterStatement` (`root_generation = 1, roster_seq = 1`).
    pub genesis_statement: DeviceRosterStatement,
    /// Pre-encoded canonical transcript bytes of `genesis_statement`.
    pub canonical_payload: Vec<u8>,
    /// Domain-separated SHA-256 hash of `canonical_payload`.
    pub statement_hash: [u8; 32],
    /// Authoritative server timestamp.
    pub now: DateTime<Utc>,
}

/// Result of atomic initial root identity + genesis roster registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterAccountRootResult {
    /// Created `account_root_identities` record.
    pub root_identity: AccountRootIdentityRecord,
    /// Created genesis `device_roster_statements` record.
    pub genesis_statement: DeviceRosterStatementRecord,
}

/// Scoped ADR-005 §3.3.3 `pending_approval` recovery-activation context passed to
/// `POST /v1/identity/roster` when the `DPoP` caller device is currently `pending_approval`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalRecoveryContext {
    /// Caller's `pending_approval` device identifier proved via `DPoP`.
    pub caller_device_id: DeviceId,
    /// Caller's currently unbound session ID to bind atomically ONLY on commit.
    pub session_id: Uuid,
}

/// Atomic request to append a `DeviceRosterStatement` and apply device activations/revocations.
#[derive(Debug, Clone)]
pub struct AppendDeviceRosterRequest {
    /// Authenticated owning user identifier.
    pub user_id: UserId,
    /// `DPoP`-authenticated caller device identifier.
    pub caller_device_id: DeviceId,
    /// Present iff the `DPoP` middleware observed `caller_device.status == PendingApproval`.
    pub pending_recovery: Option<PendingApprovalRecoveryContext>,
    /// Pre-validated `DeviceRosterStatement`.
    pub statement: DeviceRosterStatement,
    /// Pre-encoded canonical transcript bytes of `statement`.
    pub canonical_payload: Vec<u8>,
    /// Domain-separated SHA-256 hash of `canonical_payload`.
    pub statement_hash: [u8; 32],
    /// Authoritative server timestamp.
    pub now: DateTime<Utc>,
}

/// Result of atomically appending a `DeviceRosterStatement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendDeviceRosterResult {
    /// Updated `account_root_identities` record.
    pub root_identity: AccountRootIdentityRecord,
    /// Appended `device_roster_statements` record.
    pub statement: DeviceRosterStatementRecord,
    /// Sorted device IDs transitioned `pending_approval -> active`.
    pub activated_device_ids: Vec<DeviceId>,
    /// Sorted device IDs transitioned `active | pending_approval -> revoked`.
    pub revoked_device_ids: Vec<DeviceId>,
    /// Number of sessions cascade-revoked across revoked devices.
    pub revoked_sessions: u64,
    /// Number of wrapped envelopes cascade-revoked across revoked devices.
    pub revoked_envelopes: u64,
    /// Sorted, deduplicated workspace IDs marked `stale` (`DEVICE_REVOKED`).
    pub affected_stale_workspace_ids: Vec<WorkspaceId>,
    /// Non-`None` iff a `pending_approval` recovery session was atomically bound on commit.
    pub session_bound_device_id: Option<DeviceId>,
}

/// Atomic break-glass root identity reset request (`POST /v1/identity/root/reset`).
#[derive(Debug, Clone)]
pub struct ResetAccountRootRequest {
    /// Target user whose root identity is being reset.
    pub user_id: UserId,
    /// Signing algorithm for the replacement root key.
    pub signature_algorithm: SigningAlgorithm,
    /// Replacement 32-byte canonical Ed25519 root public key (`RPK_u'`).
    pub new_root_signing_pk_ed25519: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Optional Phase-2 replacement ML-DSA-65 public key (`None` in Phase 1).
    pub new_pq_signing_pk: Option<Vec<u8>>,
    /// Authoritative server timestamp.
    pub now: DateTime<Utc>,
}

/// Result of atomic break-glass root identity reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetAccountRootResult {
    /// Updated `account_root_identities` record (`root_generation + 1`, `current_roster_seq = 0`).
    pub root_identity: AccountRootIdentityRecord,
    /// Number of `active` + `pending_approval` devices revoked.
    pub revoked_devices: u64,
    /// Number of active sessions revoked.
    pub revoked_sessions: u64,
    /// Number of active wrapped key envelopes revoked.
    pub revoked_envelopes: u64,
    /// Sorted, deduplicated workspace IDs marked `stale` (`ACCOUNT_REVOKED`).
    pub affected_stale_workspace_ids: Vec<WorkspaceId>,
}

/// Atomic request to append a `WorkspaceAuthorityStatement` and sync `workspace_roles`.
#[derive(Debug, Clone)]
pub struct AppendWorkspaceAuthorityRequest {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Authenticated caller user identifier (must equal `statement.signer_user_id`).
    pub caller_user_id: UserId,
    /// Pre-validated `WorkspaceAuthorityStatement`.
    pub statement: WorkspaceAuthorityStatement,
    /// Pre-encoded canonical transcript bytes of `statement`.
    pub canonical_payload: Vec<u8>,
    /// Domain-separated SHA-256 hash of `canonical_payload`.
    pub statement_hash: [u8; 32],
    /// Authoritative server timestamp.
    pub now: DateTime<Utc>,
}

/// Result of atomically appending a `WorkspaceAuthorityStatement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendWorkspaceAuthorityResult {
    /// Appended `workspace_authority_statements` record.
    pub statement: WorkspaceAuthorityStatementRecord,
    /// Sorted user IDs whose active workspace-level role was removed by this transition.
    pub removed_user_ids: Vec<UserId>,
    /// Number of active wrapped envelopes revoked for removed members in this workspace.
    pub revoked_envelopes: u64,
    /// Whether the workspace manifest WKEK epoch was marked `stale`.
    pub wkek_marked_stale: bool,
    /// Affected stale workspace IDs (`[workspace_id]` iff `wkek_marked_stale`, else empty).
    pub affected_stale_workspace_ids: Vec<WorkspaceId>,
}

/// Request context for verifying and persisting a `WkekEpochCommitment` either standalone
/// (`POST /v1/workspaces/{ws}/wkek-commitment`) or inline with manifest create/rotate.
#[derive(Debug, Clone)]
pub struct WkekCommitmentSubmission {
    /// Authenticated caller user identifier (must equal `commitment.signer_user_id`).
    pub caller_user_id: UserId,
    /// Optional DPoP-authenticated caller device identifier (checked when `signer_roster_seq >= 1`).
    pub caller_device_id: Option<DeviceId>,
    /// Parsed `WkekEpochCommitment`.
    pub commitment: WkekEpochCommitment,
    /// Pre-encoded canonical binary transcript bytes.
    pub canonical_payload: Vec<u8>,
    /// Domain-separated SHA-256 hash of `canonical_payload`.
    pub commitment_hash: [u8; 32],
    /// Whether global/request strict PQ enforcement requires `wrap_posture == StrictPqHybrid`.
    pub require_strict_pq: bool,
    /// Authoritative server timestamp.
    pub now: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Wire JSON DTOs (Shared by `http.rs` and OpenAPI 3.1.0 Contract)
// ---------------------------------------------------------------------------

/// JSON input for a single device roster entry (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRosterEntryInput {
    /// Opaque device identifier.
    pub device_id: String,
    /// Roster device status (`"active"` or `"revoked"`).
    pub status: String,
    /// KEM algorithm (`"x25519"` or `"x25519-mlkem768"`).
    pub kem_algorithm: String,
    /// Base64-encoded 32-byte X25519 public key.
    pub public_key_x25519_b64: String,
    /// Optional Base64-encoded 1,184-byte ML-KEM-768 public key (present iff `x25519-mlkem768`).
    #[serde(default)]
    pub public_key_mlkem768_b64: Option<String>,
    /// Base64-encoded 32-byte Ed25519 device signing key (`DPK_d`).
    pub device_signing_pk_b64: String,
    /// Enrollment timestamp in UTC Unix seconds.
    pub enrolled_at: i64,
    /// Revocation timestamp in UTC Unix seconds (`None` iff `"active"`).
    #[serde(default)]
    pub revoked_at: Option<i64>,
}

/// JSON output for a single device roster entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRosterEntryDto {
    /// Opaque device identifier.
    pub device_id: String,
    /// Roster device status (`"active"` or `"revoked"`).
    pub status: String,
    /// KEM algorithm (`"x25519"` or `"x25519-mlkem768"`).
    pub kem_algorithm: String,
    /// Base64-encoded 32-byte X25519 public key.
    pub public_key_x25519_b64: String,
    /// Optional Base64-encoded 1,184-byte ML-KEM-768 public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_mlkem768_b64: Option<String>,
    /// Base64-encoded 32-byte Ed25519 device signing key (`DPK_d`).
    pub device_signing_pk_b64: String,
    /// Enrollment timestamp in UTC Unix seconds.
    pub enrolled_at: i64,
    /// Revocation timestamp in UTC Unix seconds (`None` iff `"active"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

impl From<&DeviceRosterEntry> for DeviceRosterEntryDto {
    fn from(entry: &DeviceRosterEntry) -> Self {
        let public_key_mlkem768_b64 = if entry.public_key_mlkem.is_empty() {
            None
        } else {
            Some(BASE64_STANDARD.encode(&entry.public_key_mlkem))
        };
        Self {
            device_id: entry.device_id.clone(),
            status: entry.status.as_str().to_owned(),
            kem_algorithm: entry.kem_algorithm.as_str().to_owned(),
            public_key_x25519_b64: BASE64_STANDARD.encode(entry.public_key_x25519),
            public_key_mlkem768_b64,
            device_signing_pk_b64: BASE64_STANDARD.encode(entry.device_signing_pk),
            enrolled_at: entry.enrolled_at,
            revoked_at: entry.revoked_at,
        }
    }
}

/// JSON input for a signed `DeviceRosterStatement` (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRosterStatementInput {
    /// Wire format version (must be `1`).
    #[serde(default = "default_format_version_one")]
    pub format_version: u16,
    /// Signature algorithm (`"ed25519"` in Phase 1).
    #[serde(default = "default_ed25519_alg")]
    pub signature_algorithm: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Monotonic root key generation (`>= 1`).
    pub root_generation: u64,
    /// Monotonic per-generation roster sequence number (`>= 1`).
    pub roster_seq: u64,
    /// 64-char hex hash of previous statement (all-zero iff `roster_seq == 1`).
    pub prev_hash_hex: String,
    /// Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_pk_b64: String,
    /// Client issuance timestamp in UTC Unix seconds.
    pub issued_at: i64,
    /// Strictly ascending UTF-8 sorted roster entries.
    pub entries: Vec<DeviceRosterEntryInput>,
    /// Base64-encoded 64-byte Ed25519 signature over canonical binary transcript.
    pub signature_b64: String,
    /// Optional Phase-2 Base64-encoded ML-DSA-65 signature (`None` in Phase 1).
    #[serde(default)]
    pub pq_signature_b64: Option<String>,
}

/// JSON output for a persisted signed `DeviceRosterStatement`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRosterStatementDto {
    /// Wire format version (`1`).
    pub format_version: u16,
    /// Signature algorithm (`"ed25519"` or `"ed25519-mldsa65"`).
    pub signature_algorithm: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Monotonic root key generation (`>= 1`).
    pub root_generation: u64,
    /// Monotonic per-generation roster sequence number (`>= 1`).
    pub roster_seq: u64,
    /// 64-char lowercase hex previous statement hash.
    pub prev_hash_hex: String,
    /// 64-char lowercase hex statement hash.
    pub statement_hash_hex: String,
    /// Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_pk_b64: String,
    /// Client issuance timestamp in UTC Unix seconds.
    pub issued_at: i64,
    /// Authoritative server recording timestamp.
    pub recorded_at: DateTime<Utc>,
    /// Strictly ascending UTF-8 sorted roster entries.
    pub entries: Vec<DeviceRosterEntryDto>,
    /// Base64-encoded 64-byte Ed25519 signature.
    pub signature_b64: String,
    /// Optional Phase-2 Base64-encoded ML-DSA-65 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_b64: Option<String>,
}

impl DeviceRosterStatementDto {
    /// Projects a persisted [`DeviceRosterStatementRecord`] into its wire JSON DTO.
    pub fn from_record(rec: &DeviceRosterStatementRecord) -> Result<Self, ServerError> {
        let stmt = rec.to_statement()?;
        Ok(Self {
            format_version: stmt.format_version,
            signature_algorithm: stmt.signature_algorithm.as_str().to_owned(),
            user_id: stmt.user_id,
            root_generation: stmt.root_generation,
            roster_seq: stmt.roster_seq,
            prev_hash_hex: hex::encode(stmt.prev_hash),
            statement_hash_hex: hex::encode(rec.statement_hash),
            root_pk_b64: BASE64_STANDARD.encode(&stmt.root_pk),
            issued_at: stmt.issued_at,
            recorded_at: rec.recorded_at,
            entries: stmt
                .entries
                .iter()
                .map(DeviceRosterEntryDto::from)
                .collect(),
            signature_b64: BASE64_STANDARD.encode(stmt.signature.as_bytes()),
            pq_signature_b64: stmt
                .pq_signature
                .as_ref()
                .map(|bytes| BASE64_STANDARD.encode(bytes)),
        })
    }
}

/// JSON summary for a user's `account_root_identities` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRootIdentitySummaryDto {
    /// Owning user identifier.
    pub user_id: String,
    /// Monotonic root signing key generation (`>= 1`).
    pub root_generation: u64,
    /// Signature algorithm (`"ed25519"` or `"ed25519-mldsa65"`).
    pub signature_algorithm: String,
    /// Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_public_key_b64: String,
    /// Optional Phase-2 Base64-encoded 1,952-byte ML-DSA-65 public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signing_pk_b64: Option<String>,
    /// Latest `roster_seq` in `root_generation` (`0` right after `root/reset`).
    pub current_roster_seq: u64,
    /// 64-char lowercase hex hash of latest roster statement (`None` iff `current_roster_seq == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_roster_hash_hex: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last updated timestamp.
    pub updated_at: DateTime<Utc>,
}

impl From<&AccountRootIdentityRecord> for AccountRootIdentitySummaryDto {
    fn from(rec: &AccountRootIdentityRecord) -> Self {
        Self {
            user_id: rec.user_id.as_str().to_owned(),
            root_generation: rec.root_generation,
            signature_algorithm: rec.signature_algorithm.as_str().to_owned(),
            root_public_key_b64: BASE64_STANDARD.encode(rec.root_signing_pk_ed25519),
            pq_signing_pk_b64: rec
                .pq_signing_pk
                .as_ref()
                .map(|bytes| BASE64_STANDARD.encode(bytes)),
            current_roster_seq: rec.current_roster_seq,
            current_roster_hash_hex: rec.current_roster_hash.map(hex::encode),
            created_at: rec.created_at,
            updated_at: rec.updated_at,
        }
    }
}

/// JSON input for a workspace authority member (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceAuthorityMemberInput {
    /// Member user identifier.
    pub user_id: String,
    /// Member role (`"viewer"`, `"editor"`, `"admin"`, `"owner"`).
    pub role: String,
    /// Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub member_root_pk_b64: String,
}

/// JSON output for a workspace authority member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAuthorityMemberDto {
    /// Member user identifier.
    pub user_id: String,
    /// Member role (`"viewer"`, `"editor"`, `"admin"`, `"owner"`).
    pub role: String,
    /// Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub member_root_pk_b64: String,
}

impl From<&WorkspaceAuthorityMember> for WorkspaceAuthorityMemberDto {
    fn from(m: &WorkspaceAuthorityMember) -> Self {
        Self {
            user_id: m.user_id.clone(),
            role: m.role.as_str().to_owned(),
            member_root_pk_b64: BASE64_STANDARD.encode(&m.member_root_pk),
        }
    }
}

/// JSON input for a signed `WorkspaceAuthorityStatement` (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceAuthorityStatementInput {
    /// Wire format version (must be `1`).
    #[serde(default = "default_format_version_one")]
    pub format_version: u16,
    /// Signature algorithm (`"ed25519"` in Phase 1).
    #[serde(default = "default_ed25519_alg")]
    pub signature_algorithm: String,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Strictly monotonic per-workspace sequence number (`>= 1`).
    pub authority_seq: u64,
    /// Immutable initial committed `wk_version` pinned at `authority_seq == 1`.
    pub genesis_wk_version: u32,
    /// 64-char hex hash of previous statement (all-zero iff `authority_seq == 1`).
    pub prev_hash_hex: String,
    /// Signing user identifier.
    pub signer_user_id: String,
    /// Base64-encoded 32-byte Ed25519 root public key (`RPK_signer`).
    pub signer_root_pk_b64: String,
    /// Client issuance timestamp in UTC Unix seconds.
    pub issued_at: i64,
    /// Strictly ascending UTF-8 sorted member entries (`>= 1` Owner).
    pub members: Vec<WorkspaceAuthorityMemberInput>,
    /// Base64-encoded 64-byte Ed25519 signature over canonical binary transcript.
    pub signature_b64: String,
    /// Optional Phase-2 Base64-encoded ML-DSA-65 signature (`None` in Phase 1).
    #[serde(default)]
    pub pq_signature_b64: Option<String>,
}

/// JSON output for a persisted signed `WorkspaceAuthorityStatement`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAuthorityStatementDto {
    /// Wire format version (`1`).
    pub format_version: u16,
    /// Signature algorithm (`"ed25519"` or `"ed25519-mldsa65"`).
    pub signature_algorithm: String,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Strictly monotonic per-workspace sequence number (`>= 1`).
    pub authority_seq: u64,
    /// Immutable initial committed `wk_version`.
    pub genesis_wk_version: u32,
    /// 64-char lowercase hex hash of previous statement.
    pub prev_hash_hex: String,
    /// 64-char lowercase hex hash of this statement.
    pub authority_statement_hash_hex: String,
    /// Signing user identifier.
    pub signer_user_id: String,
    /// Base64-encoded 32-byte Ed25519 root public key (`RPK_signer`).
    pub signer_root_pk_b64: String,
    /// Client issuance timestamp in UTC Unix seconds.
    pub issued_at: i64,
    /// Authoritative server recording timestamp.
    pub recorded_at: DateTime<Utc>,
    /// Strictly ascending UTF-8 sorted member entries.
    pub members: Vec<WorkspaceAuthorityMemberDto>,
    /// Base64-encoded 64-byte Ed25519 signature.
    pub signature_b64: String,
    /// Optional Phase-2 Base64-encoded ML-DSA-65 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_b64: Option<String>,
}

impl WorkspaceAuthorityStatementDto {
    /// Projects a persisted [`WorkspaceAuthorityStatementRecord`] into its wire JSON DTO.
    pub fn from_record(rec: &WorkspaceAuthorityStatementRecord) -> Result<Self, ServerError> {
        let stmt = rec.to_statement()?;
        Ok(Self {
            format_version: stmt.format_version,
            signature_algorithm: stmt.signature_algorithm.as_str().to_owned(),
            workspace_id: stmt.workspace_id,
            authority_seq: stmt.authority_seq,
            genesis_wk_version: stmt.genesis_wk_version,
            prev_hash_hex: hex::encode(stmt.prev_hash),
            authority_statement_hash_hex: hex::encode(rec.authority_statement_hash),
            signer_user_id: stmt.signer_user_id,
            signer_root_pk_b64: BASE64_STANDARD.encode(&stmt.signer_root_pk),
            issued_at: stmt.issued_at,
            recorded_at: rec.recorded_at,
            members: stmt
                .members
                .iter()
                .map(WorkspaceAuthorityMemberDto::from)
                .collect(),
            signature_b64: BASE64_STANDARD.encode(stmt.signature.as_bytes()),
            pq_signature_b64: stmt
                .pq_signature
                .as_ref()
                .map(|bytes| BASE64_STANDARD.encode(bytes)),
        })
    }
}

/// JSON input for a signed `WkekEpochCommitment` (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WkekEpochCommitmentInput {
    /// Wire format version (must be `1`).
    #[serde(default = "default_format_version_one")]
    pub format_version: u16,
    /// Signature algorithm (`"ed25519"` in Phase 1).
    #[serde(default = "default_ed25519_alg")]
    pub signature_algorithm: String,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Committed workspace key version (`>= 1`).
    pub wk_version: u32,
    /// 64-char hex hash of previous commitment (all-zero iff `wk_version == genesis_wk_version` and 0 prior).
    pub prev_commitment_hash_hex: String,
    /// Referenced workspace authority sequence (`>= 1`).
    pub authority_seq: u64,
    /// 64-char hex hash of `WorkspaceAuthorityStatement[authority_seq]`.
    pub authority_statement_hash_hex: String,
    /// Wrap posture (`"mixed_classical"` or `"strict_pq_hybrid"`).
    pub wrap_posture: String,
    /// Payload cipher suite (`"aes-256-gcm"` or `"chacha20-poly1305"`).
    pub payload_cipher_suite: String,
    /// 64-char hex hash of sorted recipient `(user_id, device_id)` keys.
    pub recipient_devices_hash_hex: String,
    /// 64-char hex HKDF-SHA256 key confirmation tag.
    pub wkek_key_commitment_hex: String,
    /// Client issuance timestamp in UTC Unix seconds.
    pub issued_at: i64,
    /// Signing user identifier.
    pub signer_user_id: String,
    /// Signer's root signing generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer's roster sequence (`0` iff `RSK_signer`; `>= 1` iff `DSK_signer`).
    pub signer_roster_seq: u64,
    /// Optional signing device ID (`None` iff `signer_roster_seq == 0`; `Some` iff `>= 1`).
    #[serde(default)]
    pub signer_device_id: Option<String>,
    /// Base64-encoded 64-byte Ed25519 signature.
    pub signature_b64: String,
    /// Optional Phase-2 Base64-encoded ML-DSA-65 signature (`None` in Phase 1).
    #[serde(default)]
    pub pq_signature_b64: Option<String>,
}

/// JSON output for a persisted signed `WkekEpochCommitment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WkekEpochCommitmentDto {
    /// Wire format version (`1`).
    pub format_version: u16,
    /// Signature algorithm (`"ed25519"` or `"ed25519-mldsa65"`).
    pub signature_algorithm: String,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Committed workspace key version (`>= 1`).
    pub wk_version: u32,
    /// 64-char lowercase hex previous commitment hash.
    pub prev_commitment_hash_hex: String,
    /// 64-char lowercase hex hash of this commitment.
    pub commitment_hash_hex: String,
    /// Referenced workspace authority sequence (`>= 1`).
    pub authority_seq: u64,
    /// 64-char lowercase hex hash of `WorkspaceAuthorityStatement[authority_seq]`.
    pub authority_statement_hash_hex: String,
    /// Wrap posture (`"mixed_classical"` or `"strict_pq_hybrid"`).
    pub wrap_posture: String,
    /// Payload cipher suite (`"aes-256-gcm"` or `"chacha20-poly1305"`).
    pub payload_cipher_suite: String,
    /// 64-char lowercase hex hash of sorted recipient `(user_id, device_id)` keys.
    pub recipient_devices_hash_hex: String,
    /// 64-char lowercase hex HKDF-SHA256 key confirmation tag.
    pub wkek_key_commitment_hex: String,
    /// Client issuance timestamp in UTC Unix seconds.
    pub issued_at: i64,
    /// Authoritative server recording timestamp.
    pub recorded_at: DateTime<Utc>,
    /// Signing user identifier.
    pub signer_user_id: String,
    /// Signer's root signing generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer's roster sequence (`0` iff `RSK_signer`; `>= 1` iff `DSK_signer`).
    pub signer_roster_seq: u64,
    /// Signing device ID (`None` iff `signer_roster_seq == 0`; `Some` iff `>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_device_id: Option<String>,
    /// Base64-encoded 64-byte Ed25519 signature.
    pub signature_b64: String,
    /// Optional Phase-2 Base64-encoded ML-DSA-65 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_b64: Option<String>,
}

impl WkekEpochCommitmentDto {
    /// Projects a persisted [`WkekEpochCommitmentRecord`] into its wire JSON DTO.
    pub fn from_record(rec: &WkekEpochCommitmentRecord) -> Result<Self, ServerError> {
        let c = rec.to_commitment()?;
        Ok(Self {
            format_version: c.format_version,
            signature_algorithm: c.signature_algorithm.as_str().to_owned(),
            workspace_id: c.workspace_id,
            wk_version: c.wk_version,
            prev_commitment_hash_hex: hex::encode(c.prev_commitment_hash),
            commitment_hash_hex: hex::encode(rec.commitment_hash),
            authority_seq: c.authority_seq,
            authority_statement_hash_hex: hex::encode(c.authority_statement_hash),
            wrap_posture: c.wrap_posture.as_str().to_owned(),
            payload_cipher_suite: c.payload_cipher_suite.as_str().to_owned(),
            recipient_devices_hash_hex: hex::encode(c.recipient_devices_hash),
            wkek_key_commitment_hex: hex::encode(c.wkek_key_commitment),
            issued_at: c.issued_at,
            recorded_at: rec.recorded_at,
            signer_user_id: c.signer_user_id,
            signer_root_generation: c.signer_root_generation,
            signer_roster_seq: c.signer_roster_seq,
            signer_device_id: c.signer_device_id,
            signature_b64: BASE64_STANDARD.encode(c.signature.as_bytes()),
            pq_signature_b64: c
                .pq_signature
                .as_ref()
                .map(|bytes| BASE64_STANDARD.encode(bytes)),
        })
    }
}

// ---------------------------------------------------------------------------
// Wire Parsing Helpers (Zero `unwrap()`, Fail-Closed)
// ---------------------------------------------------------------------------

/// Decodes a 64-character hex string into a fixed 32-byte digest.
pub fn decode_hex_32(
    raw: &str,
    field: &str,
    err_code: &'static str,
) -> Result<[u8; 32], ServerError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(ServerError::BadRequest {
            code: err_code,
            message: format!("{field} must be exactly 64 hexadecimal characters"),
        });
    }
    let bytes = hex::decode(trimmed).map_err(|_| ServerError::BadRequest {
        code: err_code,
        message: format!("{field} is not valid hexadecimal"),
    })?;
    bytes.try_into().map_err(|_| ServerError::BadRequest {
        code: err_code,
        message: format!("{field} must decode to exactly 32 bytes"),
    })
}

/// Decodes a Base64-encoded 64-byte Ed25519 signature.
pub fn decode_ed25519_sig_b64(
    raw: &str,
    err_code: &'static str,
) -> Result<Ed25519Signature, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest {
            code: err_code,
            message: "signature_b64 must not be empty".to_owned(),
        });
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| ServerError::BadRequest {
            code: err_code,
            message: "signature_b64 is not valid standard Base64".to_owned(),
        })?;
    let sig_bytes: [u8; ED25519_SIGNATURE_LEN] =
        decoded.try_into().map_err(|_| ServerError::BadRequest {
            code: err_code,
            message: format!("Ed25519 signature must be exactly {ED25519_SIGNATURE_LEN} bytes"),
        })?;
    Ok(Ed25519Signature::from_bytes(sig_bytes))
}

/// Validates a signing algorithm and optional Phase-2 PQ public key.
pub fn parse_phase1_signing_algorithm_and_pq_pk(
    raw_alg: &str,
    raw_pq_pk_b64: Option<&str>,
) -> Result<(SigningAlgorithm, Option<Vec<u8>>), ServerError> {
    let alg =
        SigningAlgorithm::from_str_name(raw_alg.trim()).map_err(|err| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: format!("unsupported signature_algorithm: {err}"),
        })?;
    alg.ensure_phase1_supported()
        .map_err(|err| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: err.to_string(),
        })?;
    if let Some(raw_pq) = raw_pq_pk_b64 {
        let decoded =
            BASE64_STANDARD
                .decode(raw_pq.trim())
                .map_err(|_| ServerError::BadRequest {
                    code: "INVALID_PUBLIC_KEY",
                    message: "pq_signing_pk_b64 is not valid standard Base64".to_owned(),
                })?;
        if decoded.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(ServerError::BadRequest {
                code: "INVALID_PUBLIC_KEY",
                message: format!(
                    "pq_signing_pk must be exactly {ML_DSA_65_PUBLIC_KEY_LEN} bytes for ed25519-mldsa65"
                ),
            });
        }
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "pq_signing_pk_b64 must be omitted when signature_algorithm is `ed25519`"
                .to_owned(),
        });
    }
    Ok((alg, None))
}

/// Validates a Phase-1 signing algorithm and optional PQ signature field.
fn parse_phase1_statement_alg_and_pq_sig(
    raw_alg: &str,
    raw_pq_sig_b64: Option<&str>,
    err_code: &'static str,
) -> Result<(SigningAlgorithm, Option<Vec<u8>>), ServerError> {
    let alg =
        SigningAlgorithm::from_str_name(raw_alg.trim()).map_err(|err| ServerError::BadRequest {
            code: err_code,
            message: format!("unsupported signature_algorithm: {err}"),
        })?;
    alg.ensure_phase1_supported()
        .map_err(|err| ServerError::BadRequest {
            code: err_code,
            message: err.to_string(),
        })?;
    if let Some(raw_pq) = raw_pq_sig_b64 {
        let decoded =
            BASE64_STANDARD
                .decode(raw_pq.trim())
                .map_err(|_| ServerError::BadRequest {
                    code: err_code,
                    message: "pq_signature_b64 is not valid standard Base64".to_owned(),
                })?;
        if decoded.len() != ML_DSA_65_SIGNATURE_LEN {
            return Err(ServerError::BadRequest {
                code: err_code,
                message: format!("pq_signature must be exactly {ML_DSA_65_SIGNATURE_LEN} bytes"),
            });
        }
        return Err(ServerError::BadRequest {
            code: err_code,
            message: "pq_signature_b64 must be omitted when signature_algorithm is `ed25519`"
                .to_owned(),
        });
    }
    Ok((alg, None))
}

/// Parses a [`DeviceRosterStatementInput`] into a validated domain [`DeviceRosterStatement`].
pub fn parse_device_roster_statement_input(
    input: DeviceRosterStatementInput,
) -> Result<DeviceRosterStatement, ServerError> {
    if input.format_version != DEVICE_ROSTER_FORMAT_VERSION {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!(
                "unsupported DeviceRosterStatement format_version {}",
                input.format_version
            ),
        });
    }
    let (signature_algorithm, pq_signature) = parse_phase1_statement_alg_and_pq_sig(
        &input.signature_algorithm,
        input.pq_signature_b64.as_deref(),
        "DEVICE_ROSTER_INVALID",
    )?;
    let _ = UserId::new(input.user_id.clone())?;
    let prev_hash = decode_hex_32(
        &input.prev_hash_hex,
        "prev_hash_hex",
        "DEVICE_ROSTER_INVALID",
    )?;
    let root_pk = decode_and_validate_ed25519_b64(&input.root_pk_b64).map_err(|err| {
        ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!("invalid root_pk_b64: {err}"),
        }
    })?;
    let signature = decode_ed25519_sig_b64(&input.signature_b64, "DEVICE_ROSTER_INVALID")?;
    if DateTime::from_timestamp(input.issued_at, 0).is_none() {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: "issued_at timestamp out of range".to_owned(),
        });
    }

    let mut entries = Vec::with_capacity(input.entries.len());
    for entry in input.entries {
        let _ = DeviceId::new(entry.device_id.clone())?;
        let status = RosterDeviceStatus::from_str_name(entry.status.trim()).map_err(|err| {
            ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: format!("invalid roster entry status: {err}"),
            }
        })?;
        let kem_algorithm =
            RosterKemAlgorithm::from_str_name(entry.kem_algorithm.trim()).map_err(|err| {
                ServerError::BadRequest {
                    code: "DEVICE_ROSTER_INVALID",
                    message: format!("invalid roster entry kem_algorithm: {err}"),
                }
            })?;
        let public_key_x25519 = decode_and_validate_x25519_b64(&entry.public_key_x25519_b64)
            .map_err(|err| ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: format!("invalid entry public_key_x25519_b64: {err}"),
            })?;
        let public_key_mlkem = match entry.public_key_mlkem768_b64.as_deref() {
            Some(b64) => {
                decode_and_validate_mlkem768_b64(b64).map_err(|err| ServerError::BadRequest {
                    code: "DEVICE_ROSTER_INVALID",
                    message: format!("invalid entry public_key_mlkem768_b64: {err}"),
                })?
            }
            None => Vec::new(),
        };
        let device_signing_pk = decode_and_validate_ed25519_b64(&entry.device_signing_pk_b64)
            .map_err(|err| ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: format!("invalid entry device_signing_pk_b64: {err}"),
            })?;
        entries.push(DeviceRosterEntry {
            device_id: entry.device_id,
            status,
            kem_algorithm,
            public_key_x25519,
            public_key_mlkem,
            device_signing_pk,
            enrolled_at: entry.enrolled_at,
            revoked_at: entry.revoked_at,
        });
    }

    Ok(DeviceRosterStatement {
        format_version: input.format_version,
        signature_algorithm,
        user_id: input.user_id,
        root_generation: input.root_generation,
        roster_seq: input.roster_seq,
        prev_hash,
        root_pk: root_pk.to_vec(),
        issued_at: input.issued_at,
        entries,
        signature,
        pq_signature,
    })
}

/// Parses a [`WorkspaceAuthorityStatementInput`] into a validated domain
/// [`WorkspaceAuthorityStatement`].
pub fn parse_workspace_authority_statement_input(
    input: WorkspaceAuthorityStatementInput,
) -> Result<WorkspaceAuthorityStatement, ServerError> {
    if input.format_version != WORKSPACE_AUTHORITY_FORMAT_VERSION {
        return Err(ServerError::BadRequest {
            code: "WORKSPACE_AUTHORITY_INVALID",
            message: format!(
                "unsupported WorkspaceAuthorityStatement format_version {}",
                input.format_version
            ),
        });
    }
    let (signature_algorithm, pq_signature) = parse_phase1_statement_alg_and_pq_sig(
        &input.signature_algorithm,
        input.pq_signature_b64.as_deref(),
        "WORKSPACE_AUTHORITY_INVALID",
    )?;
    let _ = WorkspaceId::new(input.workspace_id.clone())?;
    let _ = UserId::new(input.signer_user_id.clone())?;
    let prev_hash = decode_hex_32(
        &input.prev_hash_hex,
        "prev_hash_hex",
        "WORKSPACE_AUTHORITY_INVALID",
    )?;
    let signer_root_pk =
        decode_and_validate_ed25519_b64(&input.signer_root_pk_b64).map_err(|err| {
            ServerError::BadRequest {
                code: "WORKSPACE_AUTHORITY_INVALID",
                message: format!("invalid signer_root_pk_b64: {err}"),
            }
        })?;
    let signature = decode_ed25519_sig_b64(&input.signature_b64, "WORKSPACE_AUTHORITY_INVALID")?;
    if DateTime::from_timestamp(input.issued_at, 0).is_none() {
        return Err(ServerError::BadRequest {
            code: "WORKSPACE_AUTHORITY_INVALID",
            message: "issued_at timestamp out of range".to_owned(),
        });
    }

    let mut members = Vec::with_capacity(input.members.len());
    for m in input.members {
        let _ = UserId::new(m.user_id.clone())?;
        let role = WorkspaceAuthorityRole::from_str_name(m.role.trim()).map_err(|err| {
            ServerError::BadRequest {
                code: "WORKSPACE_AUTHORITY_INVALID",
                message: format!("invalid member role: {err}"),
            }
        })?;
        let member_root_pk =
            decode_and_validate_ed25519_b64(&m.member_root_pk_b64).map_err(|err| {
                ServerError::BadRequest {
                    code: "WORKSPACE_AUTHORITY_INVALID",
                    message: format!("invalid member_root_pk_b64: {err}"),
                }
            })?;
        members.push(WorkspaceAuthorityMember {
            user_id: m.user_id,
            role,
            member_root_pk: member_root_pk.to_vec(),
        });
    }

    Ok(WorkspaceAuthorityStatement {
        format_version: input.format_version,
        signature_algorithm,
        workspace_id: input.workspace_id,
        authority_seq: input.authority_seq,
        genesis_wk_version: input.genesis_wk_version,
        prev_hash,
        signer_user_id: input.signer_user_id,
        signer_root_pk: signer_root_pk.to_vec(),
        issued_at: input.issued_at,
        members,
        signature,
        pq_signature,
    })
}

/// Parses a [`WkekEpochCommitmentInput`] into a validated domain [`WkekEpochCommitment`].
pub fn parse_wkek_epoch_commitment_input(
    input: WkekEpochCommitmentInput,
) -> Result<WkekEpochCommitment, ServerError> {
    if input.format_version != WKEK_EPOCH_COMMITMENT_FORMAT_VERSION {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: format!(
                "unsupported WkekEpochCommitment format_version {}",
                input.format_version
            ),
        });
    }
    let (signature_algorithm, pq_signature) = parse_phase1_statement_alg_and_pq_sig(
        &input.signature_algorithm,
        input.pq_signature_b64.as_deref(),
        "WKEK_COMMITMENT_INVALID",
    )?;
    let _ = WorkspaceId::new(input.workspace_id.clone())?;
    let _ = UserId::new(input.signer_user_id.clone())?;
    let prev_commitment_hash = decode_hex_32(
        &input.prev_commitment_hash_hex,
        "prev_commitment_hash_hex",
        "WKEK_COMMITMENT_INVALID",
    )?;
    let authority_statement_hash = decode_hex_32(
        &input.authority_statement_hash_hex,
        "authority_statement_hash_hex",
        "WKEK_COMMITMENT_INVALID",
    )?;
    let wrap_posture =
        WkekWrapPosture::from_str_name(input.wrap_posture.trim()).map_err(|err| {
            ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: format!("invalid wrap_posture: {err}"),
            }
        })?;
    let payload_cipher_suite = CipherSuite::from_str_name(input.payload_cipher_suite.trim())
        .ok_or_else(|| ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: format!(
                "unsupported payload_cipher_suite `{}`",
                input.payload_cipher_suite
            ),
        })?;
    let recipient_devices_hash = decode_hex_32(
        &input.recipient_devices_hash_hex,
        "recipient_devices_hash_hex",
        "WKEK_COMMITMENT_INVALID",
    )?;
    let wkek_key_commitment = decode_hex_32(
        &input.wkek_key_commitment_hex,
        "wkek_key_commitment_hex",
        "WKEK_COMMITMENT_INVALID",
    )?;
    if DateTime::from_timestamp(input.issued_at, 0).is_none() {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "issued_at timestamp out of range".to_owned(),
        });
    }
    let signer_device_id = match input.signer_device_id {
        Some(raw) => {
            let dev = DeviceId::new(raw)?;
            Some(dev.as_str().to_owned())
        }
        None => None,
    };
    let signature = decode_ed25519_sig_b64(&input.signature_b64, "WKEK_COMMITMENT_INVALID")?;

    Ok(WkekEpochCommitment {
        format_version: input.format_version,
        signature_algorithm,
        workspace_id: input.workspace_id,
        wk_version: input.wk_version,
        prev_commitment_hash,
        authority_seq: input.authority_seq,
        authority_statement_hash,
        wrap_posture,
        payload_cipher_suite,
        recipient_devices_hash,
        wkek_key_commitment,
        issued_at: input.issued_at,
        signer_user_id: input.signer_user_id,
        signer_root_generation: input.signer_root_generation,
        signer_roster_seq: input.signer_roster_seq,
        signer_device_id,
        signature,
        pq_signature,
    })
}

// ---------------------------------------------------------------------------
// Deterministic CryptoError -> ServerError Mapping Helpers
// ---------------------------------------------------------------------------

/// Maps a [`CryptoError`] from `DeviceRosterStatement` verification into a deterministic HTTP error.
#[must_use]
pub fn map_roster_crypto_err(err: CryptoError) -> ServerError {
    match err {
        CryptoError::SequenceMismatch { expected, actual } => ServerError::Conflict {
            code: "ROSTER_SEQUENCE_CONFLICT",
            message: format!("device roster sequence mismatch: expected {expected}, got {actual}"),
        },
        CryptoError::AuthorityPermissionDenied(msg) => ServerError::Forbidden(msg),
        other => ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: other.to_string(),
        },
    }
}

/// Maps a [`CryptoError`] from `WorkspaceAuthorityStatement` verification into a deterministic HTTP error.
#[must_use]
pub fn map_authority_crypto_err(err: CryptoError) -> ServerError {
    match err {
        CryptoError::SequenceMismatch { expected, actual } => ServerError::Conflict {
            code: "AUTHORITY_SEQUENCE_CONFLICT",
            message: format!(
                "workspace authority sequence mismatch: expected {expected}, got {actual}"
            ),
        },
        CryptoError::LastWorkspaceOwner => ServerError::Conflict {
            code: "LAST_WORKSPACE_OWNER",
            message: "workspace authority statement must retain at least one active owner"
                .to_owned(),
        },
        CryptoError::AuthorityPermissionDenied(msg) => ServerError::Forbidden(msg),
        other => ServerError::BadRequest {
            code: "WORKSPACE_AUTHORITY_INVALID",
            message: other.to_string(),
        },
    }
}

/// Maps a [`CryptoError`] from `WkekEpochCommitment` verification into a deterministic HTTP error.
#[must_use]
pub fn map_wkek_crypto_err(err: CryptoError) -> ServerError {
    match err {
        CryptoError::SequenceMismatch { expected, actual } => ServerError::Conflict {
            code: "WKEK_COMMITMENT_CONFLICT",
            message: format!(
                "WKEK epoch commitment sequence conflict: expected {expected}, got {actual}"
            ),
        },
        CryptoError::AuthorityPermissionDenied(msg) => ServerError::Forbidden(msg),
        other => ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: other.to_string(),
        },
    }
}

/// Converts a [`WorkspaceAuthorityRole`] into the server's [`WorkspaceRole`].
#[must_use]
pub const fn authority_role_to_workspace_role(role: WorkspaceAuthorityRole) -> WorkspaceRole {
    match role {
        WorkspaceAuthorityRole::Viewer => WorkspaceRole::Viewer,
        WorkspaceAuthorityRole::Editor => WorkspaceRole::Editor,
        WorkspaceAuthorityRole::Admin => WorkspaceRole::Admin,
        WorkspaceAuthorityRole::Owner => WorkspaceRole::Owner,
    }
}

// ---------------------------------------------------------------------------
// Shared Store Reconciliation & Verification Helpers (InMemory + Postgres Parity)
// ---------------------------------------------------------------------------

/// Constant-time comparison helper for fixed 32-byte keys or digests.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constant-time comparison helper for arbitrary-length byte slices.
#[must_use]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn verify_roster_entry_matches_db_device(
    entry: &DeviceRosterEntry,
    db_device: &DevicePublicKeyRecord,
    expected_user_id: &UserId,
) -> Result<(), ServerError> {
    if db_device.user_id != *expected_user_id {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!(
                "roster entry device `{}` is not owned by user `{expected_user_id}`",
                entry.device_id
            ),
        });
    }
    if db_device.algorithm.to_roster_kem_algorithm() != entry.kem_algorithm {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!(
                "roster entry device `{}` kem_algorithm `{}` does not match registered device algorithm `{}`",
                entry.device_id,
                entry.kem_algorithm.as_str(),
                db_device.algorithm.as_db_str()
            ),
        });
    }
    if !ct_eq_32(&db_device.public_key_x25519, &entry.public_key_x25519) {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!(
                "roster entry device `{}` public_key_x25519 does not match registered device key",
                entry.device_id
            ),
        });
    }
    let db_mlkem_slice = db_device.public_key_mlkem768.as_deref().unwrap_or(&[]);
    if !ct_eq_slice(db_mlkem_slice, &entry.public_key_mlkem) {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!(
                "roster entry device `{}` public_key_mlkem768 does not match registered device key",
                entry.device_id
            ),
        });
    }
    let Some(db_ed25519) = db_device.public_key_ed25519.as_ref() else {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!(
                "roster entry device `{}` does not have an enrolled Ed25519 DPoP public key",
                entry.device_id
            ),
        });
    };
    if !ct_eq_32(db_ed25519, &entry.device_signing_pk) {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: format!(
                "roster entry device `{}` device_signing_pk does not match registered Ed25519 key",
                entry.device_id
            ),
        });
    }
    Ok(())
}

/// Validates genesis `DeviceRosterStatement[1, 1]` against the user's locked `device_public_keys`.
pub fn reconcile_genesis_roster_with_devices(
    user_id: &UserId,
    statement: &DeviceRosterStatement,
    db_devices: &[DevicePublicKeyRecord],
) -> Result<(), ServerError> {
    let db_map: HashMap<&str, &DevicePublicKeyRecord> = db_devices
        .iter()
        .map(|d| (d.device_id.as_str(), d))
        .collect();

    let mut active_entry_count = 0usize;
    let mut entry_ids = BTreeSet::new();
    for entry in &statement.entries {
        let Some(db_dev) = db_map.get(entry.device_id.as_str()) else {
            return Err(ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: format!(
                    "genesis roster references unknown device `{}`",
                    entry.device_id
                ),
            });
        };
        verify_roster_entry_matches_db_device(entry, db_dev, user_id)?;
        match entry.status {
            RosterDeviceStatus::Active => {
                if db_dev.status != DeviceKeyStatus::Active {
                    return Err(ServerError::BadRequest {
                        code: "DEVICE_ROSTER_INVALID",
                        message: format!(
                            "genesis roster can only mark currently active device `{}` as active (found status `{}`)",
                            entry.device_id,
                            db_dev.status.as_db_str()
                        ),
                    });
                }
                active_entry_count += 1;
            }
            RosterDeviceStatus::Revoked => {
                if db_dev.status != DeviceKeyStatus::Revoked {
                    return Err(ServerError::BadRequest {
                        code: "DEVICE_ROSTER_INVALID",
                        message: format!(
                            "genesis roster can only mark already-revoked device `{}` as revoked (found status `{}`)",
                            entry.device_id,
                            db_dev.status.as_db_str()
                        ),
                    });
                }
            }
        }
        entry_ids.insert(entry.device_id.as_str());
    }

    if active_entry_count == 0 {
        return Err(ServerError::BadRequest {
            code: "DEVICE_ROSTER_INVALID",
            message: "genesis device roster must include at least one active device".to_owned(),
        });
    }

    for dev in db_devices {
        if dev.status == DeviceKeyStatus::Active && !entry_ids.contains(dev.device_id.as_str()) {
            return Err(ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: format!(
                    "genesis device roster omits currently active device `{}`",
                    dev.device_id
                ),
            });
        }
    }

    Ok(())
}

/// Deterministic device status mutations computed from a verified `DeviceRosterStatement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterDeviceReconciliation {
    /// Sorted device IDs transitioning `PendingApproval -> Active`.
    pub newly_activated_device_ids: Vec<DeviceId>,
    /// Sorted device IDs transitioning `Active | PendingApproval -> Revoked`.
    pub newly_revoked_device_ids: Vec<DeviceId>,
    /// `true` iff the caller device was `PendingApproval` in DB and is being recovery-activated.
    pub is_recovery_activation: bool,
}

/// Reconciles a verified `DeviceRosterStatement` against the user's locked `device_public_keys`
/// and enforces ADR-005 §3.3.3 scoped `pending_approval` `DPoP` recovery-activation rules.
pub fn reconcile_roster_transition_with_devices(
    user_id: &UserId,
    caller_device_id: &DeviceId,
    statement: &DeviceRosterStatement,
    db_devices: &[DevicePublicKeyRecord],
    pending_recovery: Option<&PendingApprovalRecoveryContext>,
) -> Result<RosterDeviceReconciliation, ServerError> {
    let db_map: HashMap<&str, &DevicePublicKeyRecord> = db_devices
        .iter()
        .map(|d| (d.device_id.as_str(), d))
        .collect();

    // Re-check caller device's live DB status strictly under Level 4 lock!
    let Some(caller_db_device) = db_map.get(caller_device_id.as_str()) else {
        return Err(ServerError::DpopDeviceRevoked);
    };
    let caller_is_pending = match caller_db_device.status {
        DeviceKeyStatus::Revoked => return Err(ServerError::DpopDeviceRevoked),
        DeviceKeyStatus::PendingApproval => {
            if pending_recovery.is_none() {
                return Err(ServerError::DpopDeviceRevoked);
            }
            true
        }
        DeviceKeyStatus::Active => false,
    };

    let currently_active_ids: BTreeSet<&str> = db_devices
        .iter()
        .filter(|d| d.status == DeviceKeyStatus::Active)
        .map(|d| d.device_id.as_str())
        .collect();

    let mut entry_ids = BTreeSet::new();
    let mut newly_activated_set: BTreeSet<String> = BTreeSet::new();
    let mut newly_revoked_set: BTreeSet<String> = BTreeSet::new();

    for entry in &statement.entries {
        let Some(db_dev) = db_map.get(entry.device_id.as_str()) else {
            return Err(ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: format!("roster references unknown device `{}`", entry.device_id),
            });
        };
        verify_roster_entry_matches_db_device(entry, db_dev, user_id)?;
        match (entry.status, db_dev.status) {
            (RosterDeviceStatus::Active, DeviceKeyStatus::Revoked) => {
                return Err(ServerError::BadRequest {
                    code: "DEVICE_ROSTER_INVALID",
                    message: format!(
                        "roster cannot resurrect already-revoked device `{}`",
                        entry.device_id
                    ),
                });
            }
            (RosterDeviceStatus::Active, DeviceKeyStatus::PendingApproval) => {
                newly_activated_set.insert(entry.device_id.clone());
            }
            (RosterDeviceStatus::Active, DeviceKeyStatus::Active)
            | (RosterDeviceStatus::Revoked, DeviceKeyStatus::Revoked) => {}
            (
                RosterDeviceStatus::Revoked,
                DeviceKeyStatus::Active | DeviceKeyStatus::PendingApproval,
            ) => {
                newly_revoked_set.insert(entry.device_id.clone());
            }
        }
        entry_ids.insert(entry.device_id.as_str());
    }

    // Cannot silently omit any currently `Active` DB device.
    for active_id in &currently_active_ids {
        if !entry_ids.contains(*active_id) {
            return Err(ServerError::BadRequest {
                code: "DEVICE_ROSTER_INVALID",
                message: format!(
                    "device roster omits currently active device `{active_id}`; revoke it explicitly instead"
                ),
            });
        }
    }

    // ADR-005 §3.3.3 & §3.1.5 Scoped `pending_approval` DPoP Recovery-Activation Gate:
    // Permitted STRICTLY iff the `RSK_u`-signed statement activates THIS `pending_approval`
    // caller device AND either:
    //   (a) 0 currently active devices exist (e.g. post-`root/reset` or all devices already revoked), OR
    //   (b) EVERY currently active device is simultaneously revoked in this statement.
    if caller_is_pending {
        let activates_caller = newly_activated_set.contains(caller_device_id.as_str());
        let revokes_all_active = currently_active_ids.is_empty()
            || currently_active_ids
                .iter()
                .all(|active_id| newly_revoked_set.contains(*active_id));
        if !activates_caller || !revokes_all_active {
            return Err(ServerError::DpopDeviceRevoked);
        }
    }

    let newly_activated_device_ids = newly_activated_set
        .into_iter()
        .map(|id| DeviceId::new(id).map_err(ServerError::from))
        .collect::<Result<Vec<_>, _>>()?;
    let newly_revoked_device_ids = newly_revoked_set
        .into_iter()
        .map(|id| DeviceId::new(id).map_err(ServerError::from))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(RosterDeviceReconciliation {
        newly_activated_device_ids,
        newly_revoked_device_ids,
        is_recovery_activation: caller_is_pending,
    })
}

/// Verifies that a [`WkekEpochCommitment`]'s `recipient_devices_hash`, `wrap_posture`,
/// and `payload_cipher_suite` match the exact active manifest envelopes & locked recipient
/// device records for `wk_version`.
pub fn verify_wkek_commitment_envelope_binding<S: std::hash::BuildHasher>(
    commitment: &WkekEpochCommitment,
    envelopes: &[WrappedKeyEnvelopeRecord],
    devices_by_id: &HashMap<String, DevicePublicKeyRecord, S>,
    require_strict_pq: bool,
) -> Result<(), ServerError> {
    if envelopes.is_empty() {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "WKEK epoch commitment requires at least one active manifest envelope"
                .to_owned(),
        });
    }
    if require_strict_pq && commitment.wrap_posture != WkekWrapPosture::StrictPqHybrid {
        return Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            message: "strict Post-Quantum policy requires wrap_posture = `strict_pq_hybrid`"
                .to_owned(),
        });
    }

    let mut recipients = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        if env.payload_cipher_suite != commitment.payload_cipher_suite {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: format!(
                    "manifest envelope payload_cipher_suite `{}` does not match commitment `{}`",
                    env.payload_cipher_suite.as_str(),
                    commitment.payload_cipher_suite.as_str()
                ),
            });
        }
        if commitment.wrap_posture == WkekWrapPosture::StrictPqHybrid
            && !env.wrap_algorithm.is_hybrid()
        {
            return Err(ServerError::BadRequest {
                code: "PQ_HYBRID_KEM_REQUIRED",
                message: format!(
                    "strict_pq_hybrid WKEK commitment rejects classical wrap_algorithm `{}`",
                    env.wrap_algorithm.as_str()
                ),
            });
        }
        let dev = devices_by_id
            .get(env.recipient_device_id.as_str())
            .ok_or_else(|| ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: format!(
                    "recipient device `{}` not found while verifying WKEK commitment",
                    env.recipient_device_id
                ),
            })?;
        let dpk_bytes = dev
            .public_key_ed25519
            .ok_or_else(|| ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: format!(
                    "recipient device `{}` lacks an Ed25519 public key required for WKEK commitment",
                    env.recipient_device_id
                ),
            })?;
        let device_signing_pk =
            Ed25519VerifyingKey::try_from_bytes(dpk_bytes).map_err(map_wkek_crypto_err)?;
        recipients.push(WkekRecipientDevice {
            user_id: env.recipient_user_id.as_str().to_owned(),
            device_id: env.recipient_device_id.as_str().to_owned(),
            kem_algorithm: dev.algorithm.to_roster_kem_algorithm(),
            public_key_x25519: dev.public_key_x25519,
            public_key_mlkem768: dev.public_key_mlkem768.clone().unwrap_or_default(),
            device_signing_pk,
        });
    }

    recipients.sort_by(|a, b| {
        a.user_id
            .as_bytes()
            .cmp(b.user_id.as_bytes())
            .then_with(|| a.device_id.as_bytes().cmp(b.device_id.as_bytes()))
    });

    validate_recipient_devices_for_posture(commitment.wrap_posture, &recipients).map_err(
        |err| {
            if commitment.wrap_posture == WkekWrapPosture::StrictPqHybrid {
                ServerError::BadRequest {
                    code: "PQ_HYBRID_KEM_REQUIRED",
                    message: err.to_string(),
                }
            } else {
                map_wkek_crypto_err(err)
            }
        },
    )?;

    let computed_hash = compute_recipient_devices_hash(&recipients).map_err(map_wkek_crypto_err)?;
    if !ct_eq_32(&computed_hash, &commitment.recipient_devices_hash) {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message:
                "WKEK commitment recipient_devices_hash does not match active manifest recipients"
                    .to_owned(),
        });
    }

    Ok(())
}

/// Resolves the authorized signing verifying key (`RPK_signer` or `DPK_signer`) for a
/// [`WkekEpochCommitment`] from the pinned [`WorkspaceAuthorityStatement`] and optional
/// signer [`DeviceRosterStatement`]s.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn resolve_wkek_commitment_signer_vk(
    commitment: &WkekEpochCommitment,
    caller_device_id: Option<&DeviceId>,
    authority_stmt: &WorkspaceAuthorityStatement,
    authority_hash: &[u8; 32],
    latest_authority_stmt: &WorkspaceAuthorityStatement,
    signer_root: Option<&AccountRootIdentityRecord>,
    signer_roster_at_seq: Option<&DeviceRosterStatement>,
    signer_latest_roster: Option<&DeviceRosterStatement>,
    signer_db_device: Option<&DevicePublicKeyRecord>,
) -> Result<Ed25519VerifyingKey, ServerError> {
    if !ct_eq_32(authority_hash, &commitment.authority_statement_hash) {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "WKEK commitment authority_statement_hash does not match workspace authority statement".to_owned(),
        });
    }

    let member = authority_stmt
        .members
        .iter()
        .find(|m| m.user_id == commitment.signer_user_id)
        .ok_or_else(|| {
            ServerError::Forbidden(
                "WKEK commitment signer is not a member in the referenced workspace authority statement"
                    .to_owned(),
            )
        })?;
    if !matches!(
        member.role,
        WorkspaceAuthorityRole::Owner | WorkspaceAuthorityRole::Admin
    ) {
        return Err(ServerError::Forbidden(
            "only workspace owners or admins may sign WKEK epoch commitments".to_owned(),
        ));
    }

    // Active-epoch commitment minting requires the signer to STILL hold Owner/Admin role
    // with an unrotated member_root_pk in the latest WorkspaceAuthorityStatement
    // (preserving concurrent add-member when signer is unchanged, while blocking stale authority_seq replay).
    let latest_member = latest_authority_stmt
        .members
        .iter()
        .find(|m| m.user_id == commitment.signer_user_id)
        .ok_or_else(|| {
            ServerError::Forbidden(
                "WKEK commitment signer is no longer a member in the latest workspace authority statement"
                    .to_owned(),
            )
        })?;
    if !matches!(
        latest_member.role,
        WorkspaceAuthorityRole::Owner | WorkspaceAuthorityRole::Admin
    ) {
        return Err(ServerError::Forbidden(
            "WKEK commitment signer is no longer a workspace owner or admin in the latest workspace authority statement"
                .to_owned(),
        ));
    }
    if !ct_eq_slice(&latest_member.member_root_pk, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "WKEK commitment signer member_root_pk has been superseded in the latest workspace authority statement"
                .to_owned(),
        });
    }

    // Bind signer_root_generation and member_root_pk to the signer's active registered root identity
    // (closing fabricated signer_root_generation and post-root-reset revoked RSK acceptance).
    let signer_root = signer_root.ok_or_else(|| ServerError::BadRequest {
        code: "WKEK_COMMITMENT_INVALID",
        message: "WKEK commitment signer does not have an active registered root identity"
            .to_owned(),
    })?;
    if commitment.signer_root_generation != signer_root.root_generation {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: format!(
                "WKEK commitment signer_root_generation {} does not match signer's active root_generation {}",
                commitment.signer_root_generation, signer_root.root_generation
            ),
        });
    }
    if !ct_eq_slice(&signer_root.root_signing_pk_ed25519, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "WKEK commitment signer member_root_pk does not match signer's active registered root identity"
                .to_owned(),
        });
    }

    if commitment.signer_roster_seq == 0 {
        if commitment.signer_device_id.is_some() {
            return Err(ServerError::BadRequest {
                code: "WKEK_COMMITMENT_INVALID",
                message: "signer_device_id must be omitted when signer_roster_seq is 0".to_owned(),
            });
        }
        return member.verifying_key().map_err(map_wkek_crypto_err);
    }

    let signer_device_id = commitment
        .signer_device_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer_device_id is required when signer_roster_seq >= 1".to_owned(),
        })?;
    if let Some(dpop_dev) = caller_device_id
        && dpop_dev.as_str() != signer_device_id
    {
        return Err(ServerError::DpopDeviceMismatch);
    }

    let roster_stmt = signer_roster_at_seq.ok_or_else(|| ServerError::BadRequest {
        code: "WKEK_COMMITMENT_INVALID",
        message: "referenced signer device roster statement not found".to_owned(),
    })?;
    if !ct_eq_slice(&roster_stmt.root_pk, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer device roster root_pk does not match member_root_pk pinned in workspace authority".to_owned(),
        });
    }
    let entry = roster_stmt
        .entries
        .iter()
        .find(|e| e.device_id == signer_device_id)
        .ok_or_else(|| ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer_device_id not present in referenced signer device roster".to_owned(),
        })?;
    if entry.status != RosterDeviceStatus::Active {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer_device_id is not active in referenced signer device roster".to_owned(),
        });
    }

    // Active-epoch commitment minting requires signer_device_id to STILL be active in BOTH
    // the signer's latest roster and `device_public_keys` (closing revoked-device forgery).
    let latest_roster = signer_latest_roster.ok_or_else(|| ServerError::BadRequest {
        code: "WKEK_COMMITMENT_INVALID",
        message: "signer latest device roster not found".to_owned(),
    })?;
    if !ct_eq_slice(&latest_roster.root_pk, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer latest device roster root_pk does not match workspace authority member_root_pk".to_owned(),
        });
    }
    let latest_entry = latest_roster
        .entries
        .iter()
        .find(|e| e.device_id == signer_device_id)
        .ok_or_else(|| ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer_device_id not present in signer's latest device roster".to_owned(),
        })?;
    if latest_entry.status != RosterDeviceStatus::Active {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "revoked signer device cannot sign a new active WKEK epoch commitment"
                .to_owned(),
        });
    }

    let db_dev = signer_db_device.ok_or_else(|| ServerError::BadRequest {
        code: "WKEK_COMMITMENT_INVALID",
        message: "signer_device_id not found in device_public_keys".to_owned(),
    })?;
    if db_dev.user_id.as_str() != commitment.signer_user_id
        || db_dev.status != DeviceKeyStatus::Active
    {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer_device_id is not an active device owned by signer_user_id".to_owned(),
        });
    }
    let Some(db_dpk) = db_dev.public_key_ed25519.as_ref() else {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer_device_id lacks an enrolled Ed25519 public key".to_owned(),
        });
    };
    if !ct_eq_32(db_dpk, &entry.device_signing_pk) {
        return Err(ServerError::BadRequest {
            code: "WKEK_COMMITMENT_INVALID",
            message: "signer_device_id Ed25519 key mismatch between DB and roster".to_owned(),
        });
    }

    entry.device_verifying_key().map_err(map_wkek_crypto_err)
}

/// Validates raw byte length `N` from PostgreSQL `BYTEA` into `[u8; N]` without `unwrap()`.
pub fn pg_bytes_to_array<const N: usize>(
    bytes: &[u8],
    field: &str,
) -> Result<[u8; N], ServerError> {
    bytes.try_into().map_err(|_| {
        ServerError::Internal(format!(
            "database column `{field}` expected {N} bytes, got {}",
            bytes.len()
        ))
    })
}

/// Validates a non-negative `BIGINT` (`i64`) from PostgreSQL into `u64` without `as` casts.
pub fn pg_i64_to_u64(raw: i64, field: &str) -> Result<u64, ServerError> {
    u64::try_from(raw).map_err(|_| {
        ServerError::Internal(format!(
            "database column `{field}` has negative value {raw}"
        ))
    })
}

/// Validates a `u64` into PostgreSQL `BIGINT` (`i64`) without truncation.
pub fn u64_to_pg_i64(val: u64, field: &str) -> Result<i64, ServerError> {
    i64::try_from(val).map_err(|_| ServerError::BadRequest {
        code: "INVALID_REQUEST",
        message: format!("{field} exceeds maximum representable 64-bit integer"),
    })
}

/// Validates that an X25519 public key byte slice is 32 bytes.
pub fn pg_bytes_to_x25519(bytes: &[u8]) -> Result<[u8; X25519_PUBLIC_KEY_LEN], ServerError> {
    pg_bytes_to_array::<X25519_PUBLIC_KEY_LEN>(bytes, "public_key_x25519")
}
