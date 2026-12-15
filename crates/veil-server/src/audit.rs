//! Tamper-evident SHA-256 hash-chained audit log domain types and verifier.
//!
//! Every policy mutation, device key enrollment/revocation, and account
//! revocation records an immutable entry chained over `prev_hash || canonical_fields`.
//!
//! # Zero-Knowledge Invariant
//! Audit entries store strictly opaque identifiers, action/decision metadata,
//! and SHA-256 digests — never plaintext filenames, document content, passwords,
//! TOTP seeds, session tokens, or unwrapped symmetric keys.

use core::fmt;

use chrono::{DateTime, TimeZone as _, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};

/// Domain separation prefix bound into every SHA-256 audit chain entry hash.
const AUDIT_HASH_DOMAIN: &[u8] = b"veil-v1-audit-log-entry";

/// Genesis previous hash (`[0u8; 32]`) used for the first entry (`seq = 1`) in the chain.
pub const GENESIS_AUDIT_HASH: [u8; 32] = [0u8; 32];

/// Input event submitted to [`crate::store::AuditStore::append_audit_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditEvent {
    /// Unique event identifier.
    pub event_id: Uuid,
    /// UTC timestamp when the audited action occurred (normalized to microsecond precision).
    pub occurred_at: DateTime<Utc>,
    /// Opaque user identifier of the actor performing the operation.
    pub actor_user_id: UserId,
    /// Optional opaque device identifier associated with the operation.
    pub actor_device_id: Option<DeviceId>,
    /// Optional opaque workspace identifier affected by the operation.
    pub workspace_id: Option<WorkspaceId>,
    /// Optional opaque resource identifier affected by the operation.
    pub resource_id: Option<ResourceId>,
    /// Stable machine-readable action name (e.g. `policy_rule_create`, `device_enroll`).
    pub action: String,
    /// Stable machine-readable decision outcome (e.g. `allow`, `deny`).
    pub decision: String,
    /// Stable machine-readable reason code (e.g. `CREATED`, `REVOKED`, `EXPLICIT_ABAC_DENY`).
    pub reason_code: String,
    /// Structured secret-free JSON metadata describing non-sensitive audit context.
    pub metadata_json: serde_json::Value,
}

impl NewAuditEvent {
    /// Constructs a new audit event with a freshly generated `UUIDv4` `event_id`
    /// and microsecond-normalized `occurred_at` timestamp.
    #[must_use]
    pub fn new(
        occurred_at: DateTime<Utc>,
        actor_user_id: UserId,
        action: impl Into<String>,
        decision: impl Into<String>,
        reason_code: impl Into<String>,
        metadata_json: serde_json::Value,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4(),
            occurred_at: truncate_to_micros(occurred_at),
            actor_user_id,
            actor_device_id: None,
            workspace_id: None,
            resource_id: None,
            action: action.into(),
            decision: decision.into(),
            reason_code: reason_code.into(),
            metadata_json,
        }
    }

    /// Attaches an optional opaque device identifier to the audit event.
    #[must_use]
    pub fn with_device(mut self, device_id: Option<DeviceId>) -> Self {
        self.actor_device_id = device_id;
        self
    }

    /// Attaches an optional opaque workspace identifier to the audit event.
    #[must_use]
    pub fn with_workspace(mut self, workspace_id: Option<WorkspaceId>) -> Self {
        self.workspace_id = workspace_id;
        self
    }

    /// Attaches an optional opaque resource identifier to the audit event.
    #[must_use]
    pub fn with_resource(mut self, resource_id: Option<ResourceId>) -> Self {
        self.resource_id = resource_id;
        self
    }
}

/// Persisted tamper-evident audit log entry in the SHA-256 hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// Strictly contiguous 1-based sequence number (`1, 2, 3, ...`).
    pub seq: i64,
    /// Unique event identifier.
    pub event_id: Uuid,
    /// UTC timestamp when the audited action occurred (microsecond precision).
    pub occurred_at: DateTime<Utc>,
    /// Opaque actor user identifier.
    pub actor_user_id: String,
    /// Optional opaque actor device identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_device_id: Option<String>,
    /// Optional opaque workspace identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Optional opaque resource identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Machine-readable action identifier.
    pub action: String,
    /// Machine-readable decision outcome.
    pub decision: String,
    /// Machine-readable reason code.
    pub reason_code: String,
    /// Structured secret-free JSON metadata.
    pub metadata_json: serde_json::Value,
    /// SHA-256 digest of the immediately preceding entry (`[0u8; 32]` for `seq = 1`).
    pub prev_hash: [u8; 32],
    /// SHA-256 digest over `prev_hash || canonical_fields`.
    pub entry_hash: [u8; 32],
}

impl AuditLogEntry {
    /// Builds a chained [`AuditLogEntry`] from a [`NewAuditEvent`], assigned `seq`,
    /// and previous entry digest `prev_hash`.
    #[must_use]
    pub fn from_event(seq: i64, prev_hash: [u8; 32], event: NewAuditEvent) -> Self {
        let occurred_at = truncate_to_micros(event.occurred_at);
        let mut entry = Self {
            seq,
            event_id: event.event_id,
            occurred_at,
            actor_user_id: event.actor_user_id.as_str().to_owned(),
            actor_device_id: event.actor_device_id.map(|id| id.as_str().to_owned()),
            workspace_id: event.workspace_id.map(|id| id.as_str().to_owned()),
            resource_id: event.resource_id.map(|id| id.as_str().to_owned()),
            action: event.action,
            decision: event.decision,
            reason_code: event.reason_code,
            metadata_json: event.metadata_json,
            prev_hash,
            entry_hash: [0u8; 32],
        };
        entry.entry_hash = compute_audit_entry_hash(&entry);
        entry
    }
}

/// Specific integrity violation detected when validating an audit hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditChainViolation {
    /// Detected a missing, duplicated, or out-of-order sequence number (e.g. deleted row).
    SequenceGap {
        /// Expected contiguous sequence number.
        expected_seq: i64,
        /// Actual sequence number encountered.
        actual_seq: i64,
    },
    /// Entry's `prev_hash` did not match the previous entry's `entry_hash` (or genesis hash).
    PrevHashMismatch {
        /// Sequence number where the broken link occurred.
        seq: i64,
    },
    /// Recomputed SHA-256 digest did not match the persisted `entry_hash` (tampered row).
    EntryHashMismatch {
        /// Sequence number of the tampered entry.
        seq: i64,
    },
}

impl fmt::Display for AuditChainViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SequenceGap {
                expected_seq,
                actual_seq,
            } => write!(
                f,
                "audit log sequence gap detected: expected seq {expected_seq}, got {actual_seq}"
            ),
            Self::PrevHashMismatch { seq } => {
                write!(f, "audit log prev_hash mismatch at seq {seq}")
            }
            Self::EntryHashMismatch { seq } => {
                write!(f, "audit log entry_hash mismatch at seq {seq}")
            }
        }
    }
}

impl std::error::Error for AuditChainViolation {}

/// Truncates a UTC timestamp to PostgreSQL `TIMESTAMPTZ` microsecond precision
/// so in-memory and PostgreSQL audit chain digests are bit-for-bit identical.
#[must_use]
pub fn truncate_to_micros(ts: DateTime<Utc>) -> DateTime<Utc> {
    Utc.timestamp_micros(ts.timestamp_micros())
        .single()
        .unwrap_or(ts)
}

/// Computes the deterministic SHA-256 hash over `prev_hash || canonical_fields`.
#[must_use]
pub fn compute_audit_entry_hash(entry: &AuditLogEntry) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_HASH_DOMAIN);
    hasher.update(entry.prev_hash);
    hasher.update(entry.seq.to_be_bytes());
    hasher.update(entry.event_id.as_bytes());
    hasher.update(entry.occurred_at.timestamp_micros().to_be_bytes());
    hash_str(&mut hasher, &entry.actor_user_id);
    hash_opt_str(&mut hasher, entry.actor_device_id.as_deref());
    hash_opt_str(&mut hasher, entry.workspace_id.as_deref());
    hash_opt_str(&mut hasher, entry.resource_id.as_deref());
    hash_str(&mut hasher, &entry.action);
    hash_str(&mut hasher, &entry.decision);
    hash_str(&mut hasher, &entry.reason_code);

    let canonical_meta = canonical_json_bytes(&entry.metadata_json);
    hash_bytes(&mut hasher, &canonical_meta);

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Verifies a contiguous segment of ordered audit log entries starting from
/// `expected_start_seq` and anchored to `expected_prev_hash`.
///
/// Uses constant-time digest comparisons ([`subtle::ConstantTimeEq`]) for every
/// 32-byte hash check and checked `i64` arithmetic to prevent overflow. Audit
/// log sequences are strictly 1-based (`seq >= 1`); non-empty segments with
/// `expected_start_seq <= 0` are rejected with [`AuditChainViolation::SequenceGap`].
/// Returns `Ok(())` cleanly for an empty slice.
pub fn verify_audit_chain_segment(
    entries: &[AuditLogEntry],
    expected_start_seq: i64,
    expected_prev_hash: [u8; 32],
) -> Result<(), AuditChainViolation> {
    let Some(first) = entries.first() else {
        return Ok(());
    };
    if expected_start_seq < 1 {
        return Err(AuditChainViolation::SequenceGap {
            expected_seq: 1,
            actual_seq: first.seq,
        });
    }

    let mut expected_seq = expected_start_seq;
    let mut prev_hash = expected_prev_hash;

    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(AuditChainViolation::SequenceGap {
                    expected_seq: i64::MAX,
                    actual_seq: entry.seq,
                })?;
        }
        if entry.seq != expected_seq {
            return Err(AuditChainViolation::SequenceGap {
                expected_seq,
                actual_seq: entry.seq,
            });
        }
        if !bool::from(entry.prev_hash.ct_eq(&prev_hash)) {
            return Err(AuditChainViolation::PrevHashMismatch { seq: entry.seq });
        }
        let recomputed = compute_audit_entry_hash(entry);
        if !bool::from(recomputed.ct_eq(&entry.entry_hash)) {
            return Err(AuditChainViolation::EntryHashMismatch { seq: entry.seq });
        }
        prev_hash = entry.entry_hash;
    }

    Ok(())
}

/// Verifies an entire ordered audit log starting from genesis (`seq = 1`).
///
/// Detects any modified field, forged hash, reordered entry, or deleted row.
pub fn verify_audit_chain(entries: &[AuditLogEntry]) -> Result<(), AuditChainViolation> {
    verify_audit_chain_segment(entries, 1, GENESIS_AUDIT_HASH)
}

fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

fn hash_str(hasher: &mut Sha256, value: &str) {
    hash_bytes(hasher, value.as_bytes());
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        None => hasher.update([0u8]),
        Some(s) => {
            hasher.update([1u8]);
            hash_str(hasher, s);
        }
    }
}

/// Produces a deterministic canonical JSON byte serialization with object keys
/// sorted lexicographically so `serde_json::Value` round-trips through Postgres
/// `JSONB` without ever perturbing the SHA-256 audit digest.
#[must_use]
pub fn canonical_json_bytes(value: &serde_json::Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(b) => {
            out.extend_from_slice(if *b { b"true" } else { b"false" });
        }
        serde_json::Value::Number(n) => {
            out.extend_from_slice(n.to_string().as_bytes());
        }
        serde_json::Value::String(s) => {
            if let Ok(encoded) = serde_json::to_vec(s) {
                out.extend_from_slice(&encoded);
            }
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(encoded_key) = serde_json::to_vec(key) {
                    out.extend_from_slice(&encoded_key);
                }
                out.push(b':');
                if let Some(val) = map.get(key) {
                    write_canonical_json(val, out);
                }
            }
            out.push(b'}');
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_chain(count: i64) -> Vec<AuditLogEntry> {
        let mut entries = Vec::new();
        let mut prev = GENESIS_AUDIT_HASH;
        let actor = UserId::new("usr_admin_01").unwrap();
        let ws = WorkspaceId::new("ws_board_01").unwrap();

        for seq in 1..=count {
            let ts = Utc
                .timestamp_opt(1_700_000_000 + seq * 10, 123_456_789)
                .single()
                .unwrap();
            let event = NewAuditEvent::new(
                ts,
                actor.clone(),
                "policy_rule_create",
                "allow",
                "CREATED",
                json!({ "z_key": seq, "a_key": "opaque" }),
            )
            .with_workspace(Some(ws.clone()));
            let entry = AuditLogEntry::from_event(seq, prev, event);
            prev = entry.entry_hash;
            entries.push(entry);
        }
        entries
    }

    #[test]
    fn valid_audit_chain_verifies_and_canonicalizes_json_keys() {
        let chain = sample_chain(4);
        assert_eq!(verify_audit_chain(&chain), Ok(()));

        // Reordered JSON object keys produce identical canonical hash.
        let mut reordered = chain[0].clone();
        reordered.metadata_json = json!({ "a_key": "opaque", "z_key": 1 });
        assert_eq!(compute_audit_entry_hash(&reordered), chain[0].entry_hash);
    }

    #[test]
    fn modified_row_is_detected_by_chain_verifier() {
        let mut chain = sample_chain(3);
        chain[1].reason_code = "TAMPERED".to_owned();
        assert_eq!(
            verify_audit_chain(&chain),
            Err(AuditChainViolation::EntryHashMismatch { seq: 2 })
        );
    }

    #[test]
    fn deleted_middle_or_first_row_is_detected_by_chain_verifier() {
        let mut missing_middle = sample_chain(3);
        missing_middle.remove(1);
        assert_eq!(
            verify_audit_chain(&missing_middle),
            Err(AuditChainViolation::SequenceGap {
                expected_seq: 2,
                actual_seq: 3,
            })
        );

        let mut missing_first = sample_chain(3);
        missing_first.remove(0);
        assert_eq!(
            verify_audit_chain(&missing_first),
            Err(AuditChainViolation::SequenceGap {
                expected_seq: 1,
                actual_seq: 2,
            })
        );
    }

    #[test]
    fn forged_prev_hash_link_is_detected() {
        let mut chain = sample_chain(2);
        chain[1].prev_hash = [0xAA; 32];
        chain[1].entry_hash = compute_audit_entry_hash(&chain[1]);
        assert_eq!(
            verify_audit_chain(&chain),
            Err(AuditChainViolation::PrevHashMismatch { seq: 2 })
        );
    }

    #[test]
    fn verify_audit_chain_segment_handles_empty_mid_chain_and_failures() {
        let chain = sample_chain(6);

        // Empty slice succeeds cleanly for any start seq / anchor hash.
        assert_eq!(
            verify_audit_chain_segment(&[], 1, GENESIS_AUDIT_HASH),
            Ok(())
        );
        assert_eq!(
            verify_audit_chain_segment(&[], 7, chain[5].entry_hash),
            Ok(())
        );

        // Full chain matches verify_audit_chain.
        assert_eq!(
            verify_audit_chain_segment(&chain, 1, GENESIS_AUDIT_HASH),
            Ok(())
        );

        // Mid-chain tail segment starting at seq 4 anchored at seq 3's entry_hash.
        assert_eq!(
            verify_audit_chain_segment(&chain[3..], 4, chain[2].entry_hash),
            Ok(())
        );

        // Wrong expected_start_seq -> SequenceGap.
        assert_eq!(
            verify_audit_chain_segment(&chain[3..], 5, chain[2].entry_hash),
            Err(AuditChainViolation::SequenceGap {
                expected_seq: 5,
                actual_seq: 4,
            })
        );

        // Wrong expected_prev_hash -> PrevHashMismatch.
        let mut wrong_prev = chain[2].entry_hash;
        wrong_prev[0] ^= 0x01;
        assert_eq!(
            verify_audit_chain_segment(&chain[3..], 4, wrong_prev),
            Err(AuditChainViolation::PrevHashMismatch { seq: 4 })
        );

        // Tampered entry inside segment -> EntryHashMismatch.
        let mut tampered_segment = chain[3..].to_vec();
        tampered_segment[1].reason_code = "FORGED".to_owned();
        assert_eq!(
            verify_audit_chain_segment(&tampered_segment, 4, chain[2].entry_hash),
            Err(AuditChainViolation::EntryHashMismatch { seq: 5 })
        );
    }

    #[test]
    fn verify_audit_chain_segment_rejects_non_positive_start_seq() {
        let actor = UserId::new("usr_admin_01").unwrap();
        let ts = Utc.timestamp_opt(1_700_000_000, 0).single().unwrap();
        let entry_seq_0 = AuditLogEntry::from_event(
            0,
            GENESIS_AUDIT_HASH,
            NewAuditEvent::new(
                ts,
                actor.clone(),
                "policy_rule_create",
                "allow",
                "SEQ_ZERO",
                json!({}),
            ),
        );
        assert_eq!(
            verify_audit_chain_segment(&[entry_seq_0], 0, GENESIS_AUDIT_HASH),
            Err(AuditChainViolation::SequenceGap {
                expected_seq: 1,
                actual_seq: 0,
            })
        );

        let entry_seq_neg = AuditLogEntry::from_event(
            -5,
            GENESIS_AUDIT_HASH,
            NewAuditEvent::new(
                ts,
                actor,
                "policy_rule_create",
                "allow",
                "SEQ_NEG",
                json!({}),
            ),
        );
        assert_eq!(
            verify_audit_chain_segment(&[entry_seq_neg], -5, GENESIS_AUDIT_HASH),
            Err(AuditChainViolation::SequenceGap {
                expected_seq: 1,
                actual_seq: -5,
            })
        );

        // Empty slice remains Ok(()) even if expected_start_seq <= 0.
        assert_eq!(
            verify_audit_chain_segment(&[], 0, GENESIS_AUDIT_HASH),
            Ok(())
        );
    }
}
