//! Administrative audit-log checkpoint verification and local owner-only pinning commands
//! (`veil admin audit-checkpoint verify|pin` and shorthand `veil admin audit-verify`, ADR-005 §3.5.4).
//!
//! # Security & Integrity Guarantees
//! - Mandatory session + admin RBAC + fresh TOTP step-up + active v3 Ed25519 `DPoP` device.
//! - Byte-identical client-side recomputation of `veil-server`'s SHA-256 audit hash chain
//!   (`AUDIT_HASH_DOMAIN = b"veil-v1-audit-log-entry"`, 23 bytes, no NUL) and strict Ed25519
//!   `verify_strict` checkpoint + transition verification via `veil-crypto`.
//! - Constant-time digest, signature, and byte comparisons everywhere via
//!   `veil_crypto::constant_time_eq_digest` (`subtle::ConstantTimeEq`).
//! - Owner-only atomic local pin storage (`0o600` Unix / protected owner-only DACL Windows)
//!   with `O_NOFOLLOW` symlink rejection and **strict zero-mutation on any verification failure**.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, SubsecRound as _, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use veil_crypto::{
    AUDIT_CHECKPOINT_FORMAT_VERSION, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
    Ed25519Signature, Ed25519VerifyingKey, SignedAuditCheckpoint, SigningAlgorithm,
    constant_time_eq_digest, verify_audit_checkpoint, verify_audit_checkpoint_transition,
};

use crate::capability::canonical_json_bytes;
use crate::client::{AuditCheckpointDto, AuditCheckpointSnapshotResponseDto, AuditLogEntryDto};
use crate::commands::{
    CommandContext, ensure_step_up, resolve_device_id, sanitize_terminal_text,
    unlock_device_keypair,
};
use crate::error::{CliError, ERR_AUDIT_ROLLBACK_DETECTED};
use crate::sanitize_url_for_display;
use crate::session::{
    normalize_server_url, read_secure_file_nofollow_bounded, write_secure_file_atomic,
};
use crate::{AdminAuditCheckpointPinArgs, AdminAuditCheckpointVerifyArgs};

/// Domain separation prefix matching `veil-server::audit::AUDIT_HASH_DOMAIN` verbatim
/// (**23 bytes, NO trailing NUL byte**).
pub const AUDIT_HASH_DOMAIN: &[u8] = b"veil-v1-audit-log-entry";

/// Genesis `prev_hash` for `audit_log` entry `seq == 1`.
pub const GENESIS_AUDIT_HASH: [u8; 32] = [0u8; 32];

/// Default filename inside `<config-dir>` storing the monotonic local audit checkpoint pin.
pub const AUDIT_CHECKPOINT_PIN_FILENAME: &str = "audit-checkpoint-pin.json";

/// Schema format version for [`AuditCheckpointPinFile`].
pub const AUDIT_CHECKPOINT_PIN_SCHEMA_VERSION: u16 = 1;

/// Maximum local pin file size accepted on read (`1 MiB`).
const MAX_AUDIT_PIN_FILE_BYTES: usize = 1024 * 1024;

/// Maximum external anchor file size accepted on read (`1 MiB`).
const MAX_AUDIT_ANCHOR_FILE_BYTES: usize = 1024 * 1024;

/// Owner-only local audit checkpoint pin persisted at `<config-dir>/audit-checkpoint-pin.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointPinFile {
    /// Pin file schema version (MUST be `1`).
    pub version: u16,
    /// Normalized Veil Orchestration Server URL bound to this pin.
    pub server_url: String,
    /// Standard Base64-encoded 32-byte Ed25519 verifying key pinned for this server.
    pub checkpoint_verifying_key_b64: String,
    /// Audit checkpoint signer key identifier.
    pub signer_key_id: String,
    /// Highest verified monotonic checkpoint ID (`>= 1`).
    pub last_verified_checkpoint_id: u64,
    /// Highest verified audit log sequence covered by the pinned checkpoint (`>= 1`).
    pub last_verified_head_seq: i64,
    /// Lowercase 64-char hex SHA-256 `entry_hash` at `last_verified_head_seq`.
    pub last_verified_head_entry_hash_hex: String,
    /// Lowercase 64-char hex SHA-256 `checkpoint_hash` at `last_verified_checkpoint_id`.
    pub last_verified_checkpoint_hash_hex: String,
    /// UTC timestamp when this pin was last updated.
    pub updated_at: DateTime<Utc>,
    /// Full verified checkpoint DTO (used for exact 11-field constant-time equality verification).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified_checkpoint: Option<AuditCheckpointDto>,
}

/// Structured output emitted by `veil admin audit-checkpoint verify|pin` and `veil admin audit-verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointVerifyOutput {
    /// Outcome status (`"verified"` or `"pinned"`).
    pub status: String,
    /// Sanitized server base URL.
    pub server_url: String,
    /// Active server checkpoint signer key identifier.
    pub signer_key_id: String,
    /// Standard Base64-encoded 32-byte Ed25519 checkpoint verifying key.
    pub checkpoint_verifying_key_b64: String,
    /// Verified server audit log head sequence (`MAX(seq)`).
    pub head_seq: i64,
    /// Latest verified checkpoint ID (`None` only when server has no checkpoints yet on `verify`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_checkpoint_id: Option<u64>,
    /// Lowercase 64-hex `checkpoint_hash` of `verified_checkpoint_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_checkpoint_hash_hex: Option<String>,
    /// Lowercase 64-hex `head_entry_hash` of `verified_checkpoint_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_head_entry_hash_hex: Option<String>,
    /// Number of signed checkpoints verified in this snapshot.
    pub verified_checkpoints_count: usize,
    /// Number of audit log entries verified in `chain_entries_segment`.
    pub verified_chain_entries_count: usize,
    /// Previously pinned local checkpoint ID, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_pinned_checkpoint_id: Option<u64>,
    /// External `--anchor-file` checkpoint ID, if supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_anchor_checkpoint_id: Option<u64>,
    /// Local pin file path when read or updated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_file_path: Option<String>,
    /// Whether the local pin file was created or monotonically advanced.
    pub pin_updated: bool,
}

/// Parsed external or local anchor representation supporting both full [`SignedAuditCheckpoint`]
/// records (S3 WORM / witness / DTO / full pin) and summary-only pin records.
#[derive(Debug, Clone)]
enum ParsedAnchor {
    Full {
        checkpoint: SignedAuditCheckpoint,
        verifying_key_b64: Option<String>,
    },
    Summary {
        checkpoint_id: u64,
        head_seq: i64,
        head_entry_hash: [u8; 32],
        checkpoint_hash: [u8; 32],
        signer_key_id: String,
        verifying_key_b64: Option<String>,
    },
}

impl ParsedAnchor {
    fn checkpoint_id(&self) -> u64 {
        match self {
            Self::Full { checkpoint, .. } => checkpoint.checkpoint_id,
            Self::Summary { checkpoint_id, .. } => *checkpoint_id,
        }
    }

    fn head_seq(&self) -> i64 {
        match self {
            Self::Full { checkpoint, .. } => checkpoint.head_seq,
            Self::Summary { head_seq, .. } => *head_seq,
        }
    }

    fn head_entry_hash(&self) -> [u8; 32] {
        match self {
            Self::Full { checkpoint, .. } => checkpoint.head_entry_hash,
            Self::Summary {
                head_entry_hash, ..
            } => *head_entry_hash,
        }
    }

    fn checkpoint_hash(&self) -> [u8; 32] {
        match self {
            Self::Full { checkpoint, .. } => checkpoint.checkpoint_hash,
            Self::Summary {
                checkpoint_hash, ..
            } => *checkpoint_hash,
        }
    }

    fn signer_key_id(&self) -> &str {
        match self {
            Self::Full { checkpoint, .. } => checkpoint.signer_key_id.as_str(),
            Self::Summary { signer_key_id, .. } => signer_key_id.as_str(),
        }
    }

    fn verifying_key_b64(&self) -> Option<&str> {
        match self {
            Self::Full {
                verifying_key_b64, ..
            }
            | Self::Summary {
                verifying_key_b64, ..
            } => verifying_key_b64.as_deref(),
        }
    }
}

fn rollback_err(msg: impl Into<String>) -> CliError {
    CliError::security_code(ERR_AUDIT_ROLLBACK_DETECTED, msg.into())
}

fn truncate_to_micros(dt: DateTime<Utc>) -> DateTime<Utc> {
    dt.trunc_subsecs(6)
}

fn decode_hex_32(raw: &str, field: &str) -> Result<[u8; 32], CliError> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(rollback_err(format!(
            "{field} must be 64-character lowercase hex"
        )));
    }
    let decoded =
        hex::decode(raw).map_err(|_| rollback_err(format!("{field} is not valid hexadecimal")))?;
    decoded
        .try_into()
        .map_err(|_| rollback_err(format!("{field} must decode to exactly 32 bytes")))
}

fn decode_verifying_key_b64(raw: &str, field: &str) -> Result<Ed25519VerifyingKey, CliError> {
    let bytes = BASE64_STANDARD
        .decode(raw.trim())
        .map_err(|_| rollback_err(format!("{field} is not valid Base64")))?;
    if bytes.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(rollback_err(format!(
            "{field} must decode to exactly {ED25519_PUBLIC_KEY_LEN} bytes"
        )));
    }
    Ed25519VerifyingKey::try_from_slice(&bytes).map_err(|err| {
        rollback_err(format!(
            "{field} is not a valid Ed25519 verifying key: {err}"
        ))
    })
}

fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn hash_str(hasher: &mut Sha256, s: &str) {
    hash_bytes(hasher, s.as_bytes());
}

fn hash_opt_str(hasher: &mut Sha256, s: Option<&str>) {
    match s {
        Some(v) => {
            hasher.update([1u8]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update([0u8]);
        }
    }
}

/// Computes the deterministic SHA-256 chain hash for an [`AuditLogEntryDto`], byte-for-byte
/// identical to `veil-server::audit::compute_audit_entry_hash`.
#[must_use]
pub fn compute_audit_entry_hash(entry: &AuditLogEntryDto) -> [u8; 32] {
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
    hasher.finalize().into()
}

/// Verifies a contiguous slice of [`AuditLogEntryDto`] records starting at `expected_start_seq`
/// with predecessor digest `expected_prev_hash` using constant-time digest comparisons.
pub fn verify_audit_chain_segment(
    entries: &[AuditLogEntryDto],
    expected_start_seq: i64,
    expected_prev_hash: [u8; 32],
) -> Result<(), CliError> {
    if entries.is_empty() {
        return Ok(());
    }
    if expected_start_seq < 1 {
        return Err(rollback_err(format!(
            "audit chain segment start seq {} is invalid (expected >= 1, first entry seq {})",
            expected_start_seq, entries[0].seq
        )));
    }
    let mut prev_hash = expected_prev_hash;
    let mut expected_seq = expected_start_seq;
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| rollback_err("audit log sequence overflow at i64::MAX"))?;
        }
        if entry.seq != expected_seq {
            return Err(rollback_err(format!(
                "audit chain sequence gap: expected seq {expected_seq}, got {}",
                entry.seq
            )));
        }
        if !constant_time_eq_digest(&entry.prev_hash, &prev_hash) {
            return Err(rollback_err(format!(
                "audit chain prev_hash mismatch at seq {}",
                entry.seq
            )));
        }
        let recomputed = compute_audit_entry_hash(entry);
        if !constant_time_eq_digest(&recomputed, &entry.entry_hash) {
            return Err(rollback_err(format!(
                "audit chain entry_hash mismatch at seq {}",
                entry.seq
            )));
        }
        prev_hash = entry.entry_hash;
    }
    Ok(())
}

/// Converts a wire [`AuditCheckpointDto`] into a canonical [`SignedAuditCheckpoint`],
/// validating format version, signing algorithm, microsecond timestamp parity, hex digests,
/// and signature byte lengths.
pub fn audit_checkpoint_dto_to_signed(
    dto: &AuditCheckpointDto,
) -> Result<SignedAuditCheckpoint, CliError> {
    if dto.format_version != AUDIT_CHECKPOINT_FORMAT_VERSION {
        return Err(rollback_err(format!(
            "unsupported audit checkpoint format_version {} (expected {AUDIT_CHECKPOINT_FORMAT_VERSION})",
            dto.format_version
        )));
    }
    let signature_algorithm =
        SigningAlgorithm::from_str_name(&dto.signature_algorithm).map_err(|err| {
            rollback_err(format!(
                "unsupported audit checkpoint signature_algorithm `{}`: {err}",
                dto.signature_algorithm
            ))
        })?;
    if truncate_to_micros(dto.captured_at).timestamp_micros() != dto.captured_at_micros {
        return Err(rollback_err(format!(
            "audit checkpoint {} captured_at does not match captured_at_micros {}",
            dto.checkpoint_id, dto.captured_at_micros
        )));
    }
    let head_entry_hash = decode_hex_32(&dto.head_entry_hash_hex, "head_entry_hash_hex")?;
    let prev_checkpoint_hash =
        decode_hex_32(&dto.prev_checkpoint_hash_hex, "prev_checkpoint_hash_hex")?;
    let checkpoint_hash = decode_hex_32(&dto.checkpoint_hash_hex, "checkpoint_hash_hex")?;
    let sig_bytes = BASE64_STANDARD
        .decode(dto.signature_b64.trim())
        .map_err(|_| rollback_err("audit checkpoint signature_b64 is not valid Base64"))?;
    let sig_arr: [u8; ED25519_SIGNATURE_LEN] = sig_bytes.try_into().map_err(|_| {
        rollback_err(format!(
            "audit checkpoint signature_b64 must decode to {ED25519_SIGNATURE_LEN} bytes"
        ))
    })?;
    let pq_signature = dto
        .pq_signature_b64
        .as_deref()
        .map(|b64| {
            BASE64_STANDARD
                .decode(b64.trim())
                .map_err(|_| rollback_err("audit checkpoint pq_signature_b64 is not valid Base64"))
        })
        .transpose()?;

    Ok(SignedAuditCheckpoint {
        format_version: dto.format_version,
        signature_algorithm,
        checkpoint_id: dto.checkpoint_id,
        head_seq: dto.head_seq,
        head_entry_hash,
        prev_checkpoint_hash,
        checkpoint_hash,
        captured_at_micros: dto.captured_at_micros,
        signer_key_id: dto.signer_key_id.clone(),
        signature: Ed25519Signature::from_bytes(sig_arr),
        pq_signature,
    })
}

/// Constant-time 64-byte signature comparison backed by `veil_crypto::constant_time_eq_digest`
/// (`subtle::ConstantTimeEq`).
fn constant_time_eq_sig64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let mut a_lo = [0u8; 32];
    let mut a_hi = [0u8; 32];
    let mut b_lo = [0u8; 32];
    let mut b_hi = [0u8; 32];
    a_lo.copy_from_slice(&a[..32]);
    a_hi.copy_from_slice(&a[32..]);
    b_lo.copy_from_slice(&b[..32]);
    b_hi.copy_from_slice(&b[32..]);
    constant_time_eq_digest(&a_lo, &b_lo) & constant_time_eq_digest(&a_hi, &b_hi)
}

/// Constant-time variable-length slice comparison backed by `veil_crypto::constant_time_eq_digest`
/// (`subtle::ConstantTimeEq`) across 32-byte blocks without early exit.
fn constant_time_eq_opt_bytes(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(pa), Some(pb)) => {
            if pa.len() != pb.len() {
                return false;
            }
            let mut equal = true;
            let mut offset = 0usize;
            while offset < pa.len() {
                let end = (offset + 32).min(pa.len());
                let len = end - offset;
                let mut chunk_a = [0u8; 32];
                let mut chunk_b = [0u8; 32];
                chunk_a[..len].copy_from_slice(&pa[offset..end]);
                chunk_b[..len].copy_from_slice(&pb[offset..end]);
                equal &= constant_time_eq_digest(&chunk_a, &chunk_b);
                offset = end;
            }
            equal
        }
        _ => false,
    }
}

/// Constant-time 11-field equality check between two [`SignedAuditCheckpoint`] values.
#[must_use]
pub fn checkpoints_equal_ct(a: &SignedAuditCheckpoint, b: &SignedAuditCheckpoint) -> bool {
    a.format_version == b.format_version
        && a.signature_algorithm == b.signature_algorithm
        && a.checkpoint_id == b.checkpoint_id
        && a.head_seq == b.head_seq
        && a.captured_at_micros == b.captured_at_micros
        && a.signer_key_id == b.signer_key_id
        && constant_time_eq_digest(&a.head_entry_hash, &b.head_entry_hash)
        && constant_time_eq_digest(&a.prev_checkpoint_hash, &b.prev_checkpoint_hash)
        && constant_time_eq_digest(&a.checkpoint_hash, &b.checkpoint_hash)
        && constant_time_eq_sig64(a.signature.as_bytes(), b.signature.as_bytes())
        && constant_time_eq_opt_bytes(a.pq_signature.as_deref(), b.pq_signature.as_deref())
}

/// Verifies a server [`AuditCheckpointSnapshotResponseDto`] against a trusted Ed25519 verifying
/// key and an optional external [`SignedAuditCheckpoint`] anchor, mirroring
/// `veil-server::audit_checkpoint::verify_audit_checkpoint_snapshot_against_anchor` verbatim.
///
/// Any rollback, truncation, hash-chain tampering, signature forgery, or key mismatch fails
/// closed with `ERR_AUDIT_ROLLBACK_DETECTED`.
#[allow(clippy::too_many_lines)]
pub fn verify_audit_checkpoint_snapshot_against_anchor(
    snapshot: &AuditCheckpointSnapshotResponseDto,
    verifying_key: &Ed25519VerifyingKey,
    external_anchor: Option<&SignedAuditCheckpoint>,
) -> Result<(), CliError> {
    if snapshot.head_seq < 0 {
        return Err(rollback_err(format!(
            "server returned negative audit head_seq {}",
            snapshot.head_seq
        )));
    }
    if snapshot.has_more_entries || snapshot.has_more_checkpoints {
        return Err(rollback_err(
            "incomplete paginated audit checkpoint snapshot; fetch all pages before verifying",
        ));
    }

    let resp_vk = decode_verifying_key_b64(
        &snapshot.checkpoint_verifying_key_b64,
        "checkpoint_verifying_key_b64",
    )?;
    if !constant_time_eq_digest(resp_vk.as_bytes(), verifying_key.as_bytes()) {
        return Err(rollback_err(
            "server checkpoint_verifying_key_b64 does not match trusted audit verifying key",
        ));
    }

    // 1. Decode & strictly verify `latest_checkpoint` if present.
    let db_latest = match snapshot.latest_checkpoint.as_ref() {
        Some(dto) => {
            let signed = audit_checkpoint_dto_to_signed(dto)?;
            verify_audit_checkpoint(&signed, verifying_key).map_err(|err| {
                rollback_err(format!(
                    "latest audit checkpoint {} failed cryptographic verification: {err}",
                    signed.checkpoint_id
                ))
            })?;
            if signed.head_seq > snapshot.head_seq {
                return Err(rollback_err(format!(
                    "latest checkpoint {} head_seq {} exceeds snapshot head_seq {}",
                    signed.checkpoint_id, signed.head_seq, snapshot.head_seq
                )));
            }
            Some(signed)
        }
        None => None,
    };

    // 2. Decode & strictly verify every checkpoint in `snapshot.checkpoints` and all transitions.
    let mut verified_checkpoints: Vec<SignedAuditCheckpoint> =
        Vec::with_capacity(snapshot.checkpoints.len());
    for dto in &snapshot.checkpoints {
        let signed = audit_checkpoint_dto_to_signed(dto)?;
        verify_audit_checkpoint(&signed, verifying_key).map_err(|err| {
            rollback_err(format!(
                "audit checkpoint {} failed cryptographic verification: {err}",
                signed.checkpoint_id
            ))
        })?;
        if signed.head_seq > snapshot.head_seq {
            return Err(rollback_err(format!(
                "audit checkpoint {} head_seq {} exceeds snapshot head_seq {}",
                signed.checkpoint_id, signed.head_seq, snapshot.head_seq
            )));
        }
        verified_checkpoints.push(signed);
    }

    if let Some(first) = verified_checkpoints.first()
        && first.checkpoint_id == 1
    {
        verify_audit_checkpoint_transition(None, first, verifying_key).map_err(|err| {
            rollback_err(format!(
                "genesis audit checkpoint 1 transition check failed: {err}"
            ))
        })?;
    }
    for pair in verified_checkpoints.windows(2) {
        verify_audit_checkpoint_transition(Some(&pair[0]), &pair[1], verifying_key).map_err(
            |err| {
                rollback_err(format!(
                    "audit checkpoint transition {} -> {} failed: {err}",
                    pair[0].checkpoint_id, pair[1].checkpoint_id
                ))
            },
        )?;
    }

    // 3. Consistency between `latest_checkpoint` and `checkpoints`.
    if !verified_checkpoints.is_empty() {
        let Some(ref latest) = db_latest else {
            return Err(rollback_err(
                "snapshot returned non-empty checkpoints while latest_checkpoint is None",
            ));
        };
        if let Some(last_cp) = verified_checkpoints.last()
            && !checkpoints_equal_ct(latest, last_cp)
        {
            return Err(rollback_err(format!(
                "snapshot latest_checkpoint ({}) does not match last item in checkpoints ({})",
                latest.checkpoint_id, last_cp.checkpoint_id
            )));
        }
    }

    // 4. Unconditionally verify `snapshot.anchor_checkpoint` whenever present.
    let db_anchor_field = match snapshot.anchor_checkpoint.as_ref() {
        Some(dto) => {
            let anchor = audit_checkpoint_dto_to_signed(dto)?;
            verify_audit_checkpoint(&anchor, verifying_key).map_err(|err| {
                rollback_err(format!(
                    "anchor checkpoint {} failed cryptographic verification: {err}",
                    anchor.checkpoint_id
                ))
            })?;
            if anchor.head_seq > snapshot.head_seq {
                return Err(rollback_err(format!(
                    "anchor checkpoint {} head_seq {} exceeds snapshot head_seq {}",
                    anchor.checkpoint_id, anchor.head_seq, snapshot.head_seq
                )));
            }
            let Some(ref latest) = db_latest else {
                return Err(rollback_err(
                    "snapshot returned anchor_checkpoint while latest_checkpoint is None",
                ));
            };
            if anchor.checkpoint_id > latest.checkpoint_id {
                return Err(rollback_err(format!(
                    "anchor checkpoint_id {} exceeds latest_checkpoint {}",
                    anchor.checkpoint_id, latest.checkpoint_id
                )));
            }
            if anchor.checkpoint_id == latest.checkpoint_id {
                if !checkpoints_equal_ct(&anchor, latest) {
                    return Err(rollback_err(format!(
                        "anchor_checkpoint and latest_checkpoint conflict at checkpoint_id {}",
                        anchor.checkpoint_id
                    )));
                }
            } else if anchor.head_seq >= latest.head_seq {
                return Err(rollback_err(format!(
                    "anchor checkpoint {} head_seq {} is not strictly less than latest {} head_seq {}",
                    anchor.checkpoint_id, anchor.head_seq, latest.checkpoint_id, latest.head_seq
                )));
            }
            if let Some(matching) = verified_checkpoints
                .iter()
                .find(|cp| cp.checkpoint_id == anchor.checkpoint_id)
                && !checkpoints_equal_ct(&anchor, matching)
            {
                return Err(rollback_err(format!(
                    "anchor_checkpoint conflicts with checkpoints list at checkpoint_id {}",
                    anchor.checkpoint_id
                )));
            }
            if let Some(first) = verified_checkpoints.first()
                && first.checkpoint_id == anchor.checkpoint_id.saturating_add(1)
            {
                verify_audit_checkpoint_transition(Some(&anchor), first, verifying_key).map_err(
                    |err| {
                        rollback_err(format!(
                            "anchor checkpoint {} -> checkpoints[0] {} transition failed: {err}",
                            anchor.checkpoint_id, first.checkpoint_id
                        ))
                    },
                )?;
            }
            Some(anchor)
        }
        None => None,
    };

    // 5. Unconditionally decode `anchor_head_entry_hash_hex` whenever present.
    let decoded_anchor_entry_hash = match snapshot.anchor_head_entry_hash_hex.as_deref() {
        Some(hex_str) => {
            if snapshot.head_seq == 0 {
                return Err(rollback_err(
                    "snapshot emitted anchor_head_entry_hash_hex when head_seq == 0",
                ));
            }
            let hash = decode_hex_32(hex_str, "anchor_head_entry_hash_hex")?;
            if let Some(ref anchor) = db_anchor_field
                && !constant_time_eq_digest(&hash, &anchor.head_entry_hash)
            {
                return Err(rollback_err(format!(
                    "audit_log entry_hash at anchor head_seq {} does not match anchor_checkpoint {}",
                    anchor.head_seq, anchor.checkpoint_id
                )));
            }
            Some(hash)
        }
        None => None,
    };

    // 6. Anchor-bound vs unanchored verification.
    if let Some(ext) = external_anchor {
        verify_audit_checkpoint(ext, verifying_key).map_err(|err| {
            rollback_err(format!(
                "external anchor checkpoint {} failed cryptographic verification: {err}",
                ext.checkpoint_id
            ))
        })?;

        // (b1) DB latest_checkpoint exists and >= external anchor.
        let Some(ref latest) = db_latest else {
            return Err(rollback_err(format!(
                "server has no audit checkpoints, but external anchor is at checkpoint_id {}",
                ext.checkpoint_id
            )));
        };
        if latest.checkpoint_id < ext.checkpoint_id {
            return Err(rollback_err(format!(
                "server audit checkpoint rolled back: latest checkpoint_id {} < anchored {}",
                latest.checkpoint_id, ext.checkpoint_id
            )));
        }
        if latest.checkpoint_id == ext.checkpoint_id && !checkpoints_equal_ct(latest, ext) {
            return Err(rollback_err(format!(
                "server checkpoint {} conflicts with external anchor (possible audit rewrite)",
                ext.checkpoint_id
            )));
        }

        // (b2) DB record at `ext.checkpoint_id` MUST exist and match `ext` in constant time.
        let in_list = verified_checkpoints
            .iter()
            .find(|cp| cp.checkpoint_id == ext.checkpoint_id);
        let db_at_ext = match (
            db_anchor_field
                .as_ref()
                .filter(|a| a.checkpoint_id == ext.checkpoint_id),
            in_list,
        ) {
            (Some(a), Some(b)) => {
                if !checkpoints_equal_ct(a, b) {
                    return Err(rollback_err(format!(
                        "snapshot anchor_checkpoint and checkpoints conflict at anchored id {}",
                        ext.checkpoint_id
                    )));
                }
                a
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                return Err(rollback_err(format!(
                    "server snapshot is missing anchored checkpoint_id {} (possible checkpoint deletion)",
                    ext.checkpoint_id
                )));
            }
        };
        if !checkpoints_equal_ct(db_at_ext, ext) {
            return Err(rollback_err(format!(
                "server checkpoint {} does not match pinned/external anchor",
                ext.checkpoint_id
            )));
        }

        // (b3) If latest > ext, `checkpoints` MUST span continuously from ext through latest.
        if latest.checkpoint_id > ext.checkpoint_id {
            let has_start = verified_checkpoints
                .iter()
                .any(|cp| cp.checkpoint_id == ext.checkpoint_id);
            let ends_at_latest = verified_checkpoints
                .last()
                .is_some_and(|cp| cp.checkpoint_id == latest.checkpoint_id);
            if !has_start || !ends_at_latest {
                return Err(rollback_err(format!(
                    "server checkpoints list does not form an unbroken chain from anchored {} to latest {}",
                    ext.checkpoint_id, latest.checkpoint_id
                )));
            }
        }

        // (c) `head_seq >= ext.head_seq` and `anchor_head_entry_hash` matches `ext.head_entry_hash`.
        if snapshot.head_seq < ext.head_seq {
            return Err(rollback_err(format!(
                "server audit_log head_seq rolled back: {} < anchored {}",
                snapshot.head_seq, ext.head_seq
            )));
        }
        let Some(anchor_entry_hash) = decoded_anchor_entry_hash else {
            return Err(rollback_err(format!(
                "server snapshot missing anchor_head_entry_hash_hex for anchored head_seq {} (possible audit_log deletion)",
                ext.head_seq
            )));
        };
        if !constant_time_eq_digest(&anchor_entry_hash, &ext.head_entry_hash) {
            return Err(rollback_err(format!(
                "server audit_log entry_hash at head_seq {} does not match anchored head_entry_hash (audit_log rewritten)",
                ext.head_seq
            )));
        }

        // (d) Verify contiguous audit chain segment from `ext.head_seq + 1..=snapshot.head_seq`.
        if snapshot.head_seq == ext.head_seq {
            if !snapshot.chain_entries_segment.is_empty() {
                return Err(rollback_err(format!(
                    "unexpected audit entries after anchored head_seq {}",
                    ext.head_seq
                )));
            }
        } else {
            let start_seq = ext
                .head_seq
                .checked_add(1)
                .ok_or_else(|| rollback_err("anchored head_seq overflow at i64::MAX"))?;
            if snapshot.chain_entries_segment.is_empty() {
                return Err(rollback_err(format!(
                    "server omitted audit_log entries {start_seq}..={} after anchor",
                    snapshot.head_seq
                )));
            }
            verify_audit_chain_segment(
                &snapshot.chain_entries_segment,
                start_seq,
                ext.head_entry_hash,
            )?;
            let last_seq = snapshot.chain_entries_segment.last().map_or(0, |e| e.seq);
            if last_seq != snapshot.head_seq {
                return Err(rollback_err(format!(
                    "audit_log chain segment ends at seq {last_seq} != snapshot head_seq {}",
                    snapshot.head_seq
                )));
            }
        }

        // Cross-check every checkpoint newer than `ext` against the verified segment entries.
        let entry_map: BTreeMap<i64, [u8; 32]> = snapshot
            .chain_entries_segment
            .iter()
            .map(|e| (e.seq, e.entry_hash))
            .collect();
        for cp in verified_checkpoints
            .iter()
            .chain(db_latest.iter())
            .filter(|cp| cp.head_seq > ext.head_seq)
        {
            let Some(seg_hash) = entry_map.get(&cp.head_seq) else {
                return Err(rollback_err(format!(
                    "verified audit_log segment missing entry at checkpoint {} head_seq {}",
                    cp.checkpoint_id, cp.head_seq
                )));
            };
            if !constant_time_eq_digest(seg_hash, &cp.head_entry_hash) {
                return Err(rollback_err(format!(
                    "audit checkpoint {} head_entry_hash disagrees with verified audit_log entry at seq {}",
                    cp.checkpoint_id, cp.head_seq
                )));
            }
        }
    } else {
        // Unanchored (initial verification from genesis or snapshot start).
        if snapshot.head_seq == 0 {
            if !snapshot.chain_entries_segment.is_empty() {
                return Err(rollback_err(
                    "snapshot has non-empty chain_entries_segment while head_seq == 0",
                ));
            }
            return Ok(());
        }

        let is_full_genesis_snapshot =
            db_anchor_field.is_none() && decoded_anchor_entry_hash.is_none();
        if is_full_genesis_snapshot {
            if snapshot.chain_entries_segment.is_empty() {
                return Err(rollback_err(format!(
                    "unanchored snapshot omitted chain_entries_segment while head_seq is {}",
                    snapshot.head_seq
                )));
            }
            if let Some(ref latest) = db_latest {
                let Some(first_cp) = verified_checkpoints.first() else {
                    return Err(rollback_err(format!(
                        "unanchored snapshot omitted checkpoints while latest_checkpoint is {}",
                        latest.checkpoint_id
                    )));
                };
                if first_cp.checkpoint_id != 1 {
                    return Err(rollback_err(format!(
                        "unanchored snapshot checkpoints must start at genesis checkpoint_id 1, got {}",
                        first_cp.checkpoint_id
                    )));
                }
            }
        }

        if snapshot.chain_entries_segment.is_empty() {
            match (&db_anchor_field, decoded_anchor_entry_hash) {
                (Some(anchor), Some(_)) if anchor.head_seq == snapshot.head_seq => {}
                (Some(anchor), _) if anchor.head_seq < snapshot.head_seq => {
                    return Err(rollback_err(format!(
                        "snapshot omitted chain_entries_segment between anchor_checkpoint head_seq {} and head_seq {}",
                        anchor.head_seq, snapshot.head_seq
                    )));
                }
                (Some(anchor), None) => {
                    return Err(rollback_err(format!(
                        "snapshot missing anchor_head_entry_hash_hex for anchor_checkpoint head_seq {}",
                        anchor.head_seq
                    )));
                }
                _ => {
                    return Err(rollback_err(format!(
                        "unanchored snapshot omitted chain_entries_segment without matching anchor_checkpoint at head_seq {}",
                        snapshot.head_seq
                    )));
                }
            }
        } else {
            let first = &snapshot.chain_entries_segment[0];
            if first.seq < 1 {
                return Err(rollback_err(format!(
                    "audit chain segment starts at invalid seq {}",
                    first.seq
                )));
            }
            if is_full_genesis_snapshot && first.seq != 1 {
                return Err(rollback_err(format!(
                    "unanchored genesis audit chain segment must start at seq 1, got {}",
                    first.seq
                )));
            }
            let expected_prev = if first.seq == 1 {
                if decoded_anchor_entry_hash.is_some() && db_anchor_field.is_none() {
                    return Err(rollback_err(
                        "unexpected anchor_head_entry_hash_hex on genesis segment without anchor_checkpoint",
                    ));
                }
                GENESIS_AUDIT_HASH
            } else if let Some(ref anchor) = db_anchor_field {
                if anchor.head_seq.checked_add(1) != Some(first.seq) {
                    return Err(rollback_err(format!(
                        "audit chain segment starts at seq {}, expected anchor_checkpoint head_seq + 1 ({})",
                        first.seq,
                        anchor.head_seq.saturating_add(1)
                    )));
                }
                anchor.head_entry_hash
            } else if let Some(hash) = decoded_anchor_entry_hash {
                hash
            } else {
                return Err(rollback_err(format!(
                    "audit chain segment starts at seq {} > 1 without anchor_head_entry_hash_hex",
                    first.seq
                )));
            };
            verify_audit_chain_segment(&snapshot.chain_entries_segment, first.seq, expected_prev)?;
            let last = snapshot
                .chain_entries_segment
                .last()
                .ok_or_else(|| rollback_err("empty audit chain segment"))?;
            if last.seq != snapshot.head_seq {
                return Err(rollback_err(format!(
                    "audit chain segment ends at seq {} != snapshot head_seq {}",
                    last.seq, snapshot.head_seq
                )));
            }
            let entry_map: BTreeMap<i64, [u8; 32]> = snapshot
                .chain_entries_segment
                .iter()
                .map(|e| (e.seq, e.entry_hash))
                .collect();
            for cp in verified_checkpoints
                .iter()
                .chain(db_latest.iter())
                .chain(db_anchor_field.iter())
            {
                if cp.head_seq >= first.seq && cp.head_seq <= last.seq {
                    let Some(seg_hash) = entry_map.get(&cp.head_seq) else {
                        return Err(rollback_err(format!(
                            "audit_log segment missing entry for checkpoint {} head_seq {}",
                            cp.checkpoint_id, cp.head_seq
                        )));
                    };
                    if !constant_time_eq_digest(seg_hash, &cp.head_entry_hash) {
                        return Err(rollback_err(format!(
                            "audit checkpoint {} head_entry_hash mismatches audit_log entry at seq {}",
                            cp.checkpoint_id, cp.head_seq
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Parses an external anchor JSON file supporting ALL 3 canonical formats cleanly:
/// 1. S3 Object Lock WORM / witness `SignedAuditCheckpoint` JSON (`signature` + `checkpoint_hash` byte arrays)
/// 2. `AuditCheckpointDto` JSON (`signature_b64` + `checkpoint_hash_hex`)
/// 3. `AuditCheckpointPinFile` JSON (`last_verified_checkpoint_id` + `last_verified_checkpoint_hash_hex`)
fn parse_external_anchor_file(path: &Path) -> Result<ParsedAnchor, CliError> {
    let raw =
        read_secure_file_nofollow_bounded(path, MAX_AUDIT_ANCHOR_FILE_BYTES)?.ok_or_else(|| {
            CliError::InvalidInput(format!(
                "external anchor file `{}` does not exist",
                path.display()
            ))
        })?;
    parse_external_anchor_json(raw.as_slice())
}

/// Parses external anchor bytes into a [`ParsedAnchor`] (exposed for unit tests).
fn parse_external_anchor_json(bytes: &[u8]) -> Result<ParsedAnchor, CliError> {
    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| CliError::InvalidInput("external anchor file is not valid JSON".to_owned()))?;
    let Some(obj) = val.as_object() else {
        return Err(CliError::InvalidInput(
            "external anchor file must be a JSON object".to_owned(),
        ));
    };

    if obj.contains_key("signature") && obj.contains_key("checkpoint_hash") {
        let checkpoint: SignedAuditCheckpoint = serde_json::from_value(val).map_err(|err| {
            CliError::InvalidInput(format!(
                "invalid S3 WORM SignedAuditCheckpoint anchor JSON: {err}"
            ))
        })?;
        return Ok(ParsedAnchor::Full {
            checkpoint,
            verifying_key_b64: None,
        });
    }
    if obj.contains_key("signature_b64") && obj.contains_key("checkpoint_hash_hex") {
        let dto: AuditCheckpointDto = serde_json::from_value(val).map_err(|err| {
            CliError::InvalidInput(format!("invalid AuditCheckpointDto anchor JSON: {err}"))
        })?;
        let checkpoint = audit_checkpoint_dto_to_signed(&dto)?;
        return Ok(ParsedAnchor::Full {
            checkpoint,
            verifying_key_b64: None,
        });
    }
    if obj.contains_key("last_verified_checkpoint_id")
        && obj.contains_key("last_verified_checkpoint_hash_hex")
    {
        let pin: AuditCheckpointPinFile = serde_json::from_value(val).map_err(|err| {
            CliError::InvalidInput(format!("invalid AuditCheckpointPinFile anchor JSON: {err}"))
        })?;
        return pin_file_to_parsed_anchor(&pin);
    }

    Err(CliError::InvalidInput(
        "anchor file is neither a valid SignedAuditCheckpoint, AuditCheckpointDto, nor AuditCheckpointPinFile"
            .to_owned(),
    ))
}

fn pin_file_to_parsed_anchor(pin: &AuditCheckpointPinFile) -> Result<ParsedAnchor, CliError> {
    if pin.version != AUDIT_CHECKPOINT_PIN_SCHEMA_VERSION {
        return Err(CliError::Config(format!(
            "unsupported audit checkpoint pin version {} (expected {AUDIT_CHECKPOINT_PIN_SCHEMA_VERSION})",
            pin.version
        )));
    }
    if pin.last_verified_checkpoint_id == 0 || pin.last_verified_head_seq <= 0 {
        return Err(CliError::Config(
            "audit checkpoint pin must have last_verified_checkpoint_id >= 1 and last_verified_head_seq >= 1"
                .to_owned(),
        ));
    }
    let _ = decode_verifying_key_b64(
        &pin.checkpoint_verifying_key_b64,
        "pin.checkpoint_verifying_key_b64",
    )?;
    let head_entry_hash = decode_hex_32(
        &pin.last_verified_head_entry_hash_hex,
        "pin.last_verified_head_entry_hash_hex",
    )?;
    let checkpoint_hash = decode_hex_32(
        &pin.last_verified_checkpoint_hash_hex,
        "pin.last_verified_checkpoint_hash_hex",
    )?;

    if let Some(ref dto) = pin.last_verified_checkpoint {
        let signed = audit_checkpoint_dto_to_signed(dto)?;
        if signed.checkpoint_id != pin.last_verified_checkpoint_id
            || signed.head_seq != pin.last_verified_head_seq
            || signed.signer_key_id != pin.signer_key_id
            || !constant_time_eq_digest(&signed.head_entry_hash, &head_entry_hash)
            || !constant_time_eq_digest(&signed.checkpoint_hash, &checkpoint_hash)
        {
            return Err(rollback_err(
                "local audit checkpoint pin embedded checkpoint disagrees with summary fields",
            ));
        }
        return Ok(ParsedAnchor::Full {
            checkpoint: signed,
            verifying_key_b64: Some(pin.checkpoint_verifying_key_b64.clone()),
        });
    }

    Ok(ParsedAnchor::Summary {
        checkpoint_id: pin.last_verified_checkpoint_id,
        head_seq: pin.last_verified_head_seq,
        head_entry_hash,
        checkpoint_hash,
        signer_key_id: pin.signer_key_id.clone(),
        verifying_key_b64: Some(pin.checkpoint_verifying_key_b64.clone()),
    })
}

fn load_local_pin_file(
    pin_path: &Path,
    expected_server_url: &str,
) -> Result<Option<(AuditCheckpointPinFile, ParsedAnchor)>, CliError> {
    let Some(raw) = read_secure_file_nofollow_bounded(pin_path, MAX_AUDIT_PIN_FILE_BYTES)? else {
        return Ok(None);
    };
    let pin: AuditCheckpointPinFile = serde_json::from_slice(raw.as_slice()).map_err(|_| {
        CliError::Serialization("local audit checkpoint pin file is malformed".to_owned())
    })?;
    if normalize_server_url(&pin.server_url) != normalize_server_url(expected_server_url) {
        return Err(CliError::Config(format!(
            "local audit checkpoint pin file is bound to server `{}`, not `{}`",
            sanitize_url_for_display(&pin.server_url),
            sanitize_url_for_display(expected_server_url)
        )));
    }
    let parsed = pin_file_to_parsed_anchor(&pin)?;
    Ok(Some((pin, parsed)))
}

fn resolve_parsed_anchor_to_signed(
    anchor: &ParsedAnchor,
    snapshot: &AuditCheckpointSnapshotResponseDto,
    verifying_key: &Ed25519VerifyingKey,
) -> Result<SignedAuditCheckpoint, CliError> {
    match anchor {
        ParsedAnchor::Full { checkpoint, .. } => Ok(checkpoint.clone()),
        ParsedAnchor::Summary {
            checkpoint_id,
            head_seq,
            head_entry_hash,
            checkpoint_hash,
            signer_key_id,
            ..
        } => {
            let candidate_dto = snapshot
                .anchor_checkpoint
                .as_ref()
                .filter(|c| c.checkpoint_id == *checkpoint_id)
                .or_else(|| {
                    snapshot
                        .checkpoints
                        .iter()
                        .find(|c| c.checkpoint_id == *checkpoint_id)
                })
                .or_else(|| {
                    snapshot
                        .latest_checkpoint
                        .as_ref()
                        .filter(|c| c.checkpoint_id == *checkpoint_id)
                })
                .ok_or_else(|| {
                    rollback_err(format!(
                        "server snapshot missing pinned checkpoint_id {checkpoint_id}"
                    ))
                })?;
            let signed = audit_checkpoint_dto_to_signed(candidate_dto)?;
            verify_audit_checkpoint(&signed, verifying_key).map_err(|err| {
                rollback_err(format!(
                    "pinned checkpoint {checkpoint_id} failed signature verification: {err}"
                ))
            })?;
            if signed.head_seq != *head_seq
                || signed.signer_key_id != *signer_key_id
                || !constant_time_eq_digest(&signed.head_entry_hash, head_entry_hash)
                || !constant_time_eq_digest(&signed.checkpoint_hash, checkpoint_hash)
            {
                return Err(rollback_err(format!(
                    "server checkpoint {checkpoint_id} does not match pinned summary hashes"
                )));
            }
            Ok(signed)
        }
    }
}

fn verify_secondary_anchor_in_snapshot(
    secondary: &ParsedAnchor,
    snapshot: &AuditCheckpointSnapshotResponseDto,
    verifying_key: &Ed25519VerifyingKey,
) -> Result<SignedAuditCheckpoint, CliError> {
    let sec_signed = resolve_parsed_anchor_to_signed(secondary, snapshot, verifying_key)?;
    verify_audit_checkpoint(&sec_signed, verifying_key).map_err(|err| {
        rollback_err(format!(
            "secondary anchor checkpoint {} failed signature verification: {err}",
            sec_signed.checkpoint_id
        ))
    })?;
    let mut matched_any = false;
    for dto in snapshot
        .anchor_checkpoint
        .iter()
        .chain(snapshot.checkpoints.iter())
        .chain(snapshot.latest_checkpoint.iter())
        .filter(|c| c.checkpoint_id == sec_signed.checkpoint_id)
    {
        let db_signed = audit_checkpoint_dto_to_signed(dto)?;
        if !checkpoints_equal_ct(&db_signed, &sec_signed) {
            return Err(rollback_err(format!(
                "secondary anchor checkpoint {} conflicts with verified server checkpoint",
                sec_signed.checkpoint_id
            )));
        }
        matched_any = true;
    }
    if !matched_any {
        return Err(rollback_err(format!(
            "server snapshot is missing secondary anchor checkpoint_id {}",
            sec_signed.checkpoint_id
        )));
    }
    if let Some(seg_entry) = snapshot
        .chain_entries_segment
        .iter()
        .find(|e| e.seq == sec_signed.head_seq)
        && !constant_time_eq_digest(&seg_entry.entry_hash, &sec_signed.head_entry_hash)
    {
        return Err(rollback_err(format!(
            "secondary anchor checkpoint {} head_entry_hash disagrees with verified audit segment at seq {}",
            sec_signed.checkpoint_id, sec_signed.head_seq
        )));
    }
    Ok(sec_signed)
}

#[derive(Clone, Copy)]
enum AuditCheckpointMode {
    Verify { update_pin: bool },
    Pin,
}

struct AuditCheckpointCommandOpts<'a> {
    pin_file_arg: Option<&'a Path>,
    anchor_file_arg: Option<&'a Path>,
    verifying_key_b64_arg: Option<&'a str>,
    device_id_arg: Option<&'a str>,
    passphrase_stdin: bool,
    totp_stdin: bool,
    mode: AuditCheckpointMode,
}

/// Executes `veil admin audit-checkpoint verify` and shorthand `veil admin audit-verify`.
pub async fn audit_checkpoint_verify(
    ctx: &mut CommandContext<'_>,
    args: &AdminAuditCheckpointVerifyArgs,
) -> Result<AuditCheckpointVerifyOutput, CliError> {
    run_audit_checkpoint_command(
        ctx,
        &AuditCheckpointCommandOpts {
            pin_file_arg: args.pin_file.as_deref(),
            anchor_file_arg: args.anchor_file.as_deref(),
            verifying_key_b64_arg: args.verifying_key_b64.as_deref(),
            device_id_arg: args.device_id.as_deref(),
            passphrase_stdin: args.passphrase_stdin,
            totp_stdin: args.totp_stdin,
            mode: AuditCheckpointMode::Verify {
                update_pin: !args.no_update_pin,
            },
        },
    )
    .await
}

/// Executes `veil admin audit-checkpoint pin`.
pub async fn audit_checkpoint_pin(
    ctx: &mut CommandContext<'_>,
    args: &AdminAuditCheckpointPinArgs,
) -> Result<AuditCheckpointVerifyOutput, CliError> {
    run_audit_checkpoint_command(
        ctx,
        &AuditCheckpointCommandOpts {
            pin_file_arg: args.pin_file.as_deref(),
            anchor_file_arg: args.anchor_file.as_deref(),
            verifying_key_b64_arg: args.verifying_key_b64.as_deref(),
            device_id_arg: args.device_id.as_deref(),
            passphrase_stdin: args.passphrase_stdin,
            totp_stdin: args.totp_stdin,
            mode: AuditCheckpointMode::Pin,
        },
    )
    .await
}

async fn run_audit_checkpoint_command(
    ctx: &mut CommandContext<'_>,
    opts: &AuditCheckpointCommandOpts<'_>,
) -> Result<AuditCheckpointVerifyOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = run_audit_checkpoint_command_inner(ctx, &mut session, opts).await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

/// Maximum pages fetched in a single `veil admin audit-checkpoint` invocation to prevent
/// unbounded client memory/CPU exhaustion against a malicious server.
const MAX_AUDIT_CHECKPOINT_PAGES: usize = 10_000;

/// Paginates `GET /v1/admin/audit-log/checkpoint` across bounded chunks (`entries_limit` and
/// `checkpoints_limit`) while enforcing verifying-key identity, monotonic `head_seq`, monotonic
/// `latest_checkpoint`, and contiguous `entry_hash` / `checkpoint_hash` chaining across pages.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn fetch_paginated_audit_checkpoint_snapshot(
    api: &crate::client::VeilApiClient,
    access_token: &crate::secret::SecretText,
    step_up_token: Option<&crate::secret::SecretText>,
    initial_since_seq: Option<i64>,
    anchor_checkpoint_id: Option<u64>,
    initial_since_checkpoint_id: Option<u64>,
    entries_limit: u32,
    checkpoints_limit: u32,
) -> Result<AuditCheckpointSnapshotResponseDto, CliError> {
    let mut merged = api
        .get_admin_audit_checkpoint_page(
            access_token,
            step_up_token,
            initial_since_seq,
            anchor_checkpoint_id,
            initial_since_checkpoint_id,
            Some(entries_limit),
            Some(checkpoints_limit),
        )
        .await?;

    let mut page_count: usize = 1;
    while merged.has_more_entries || merged.has_more_checkpoints {
        if page_count >= MAX_AUDIT_CHECKPOINT_PAGES {
            return Err(rollback_err(format!(
                "audit checkpoint pagination exceeded maximum allowed {MAX_AUDIT_CHECKPOINT_PAGES} pages"
            )));
        }
        let prev_has_more_entries = merged.has_more_entries;
        let prev_has_more_checkpoints = merged.has_more_checkpoints;

        let next_since_seq = merged
            .chain_entries_segment
            .last()
            .map(|e| e.seq)
            .or(initial_since_seq);
        let next_since_cp_id = merged
            .checkpoints
            .last()
            .map(|cp| cp.checkpoint_id.saturating_add(1))
            .or(initial_since_checkpoint_id);

        if prev_has_more_entries && merged.chain_entries_segment.is_empty() {
            return Err(rollback_err(
                "server set has_more_entries=true on an empty chain_entries_segment page",
            ));
        }
        if prev_has_more_checkpoints && merged.checkpoints.is_empty() {
            return Err(rollback_err(
                "server set has_more_checkpoints=true on an empty checkpoints page",
            ));
        }

        let page = api
            .get_admin_audit_checkpoint_page(
                access_token,
                step_up_token,
                next_since_seq,
                None,
                next_since_cp_id,
                Some(entries_limit),
                Some(checkpoints_limit),
            )
            .await?;
        page_count = page_count.saturating_add(1);

        if page.checkpoint_verifying_key_b64 != merged.checkpoint_verifying_key_b64
            || page.signer_key_id != merged.signer_key_id
        {
            return Err(rollback_err(
                "audit checkpoint verifying key or signer_key_id changed across paginated pages",
            ));
        }
        if page.head_seq < merged.head_seq {
            return Err(rollback_err(format!(
                "audit head_seq regressed across paginated pages ({} < {})",
                page.head_seq, merged.head_seq
            )));
        }
        merged.head_seq = page.head_seq;

        match (&merged.latest_checkpoint, &page.latest_checkpoint) {
            (Some(prev_latest), Some(next_latest)) => {
                if next_latest.checkpoint_id < prev_latest.checkpoint_id {
                    return Err(rollback_err(format!(
                        "latest_checkpoint regressed across paginated pages ({} < {})",
                        next_latest.checkpoint_id, prev_latest.checkpoint_id
                    )));
                }
                if next_latest.checkpoint_id == prev_latest.checkpoint_id
                    && next_latest != prev_latest
                {
                    return Err(rollback_err(format!(
                        "latest_checkpoint equivocated at checkpoint_id {} across paginated pages",
                        prev_latest.checkpoint_id
                    )));
                }
                merged.latest_checkpoint = Some(next_latest.clone());
            }
            (Some(_), None) => {
                return Err(rollback_err(
                    "latest_checkpoint disappeared across paginated pages",
                ));
            }
            (None, Some(next_latest)) => {
                merged.latest_checkpoint = Some(next_latest.clone());
            }
            (None, None) => {}
        }

        if prev_has_more_entries && page.chain_entries_segment.is_empty() {
            return Err(rollback_err(
                "server indicated has_more_entries=true but returned empty subsequent page",
            ));
        }
        if let (Some(last_prev), Some(first_next)) = (
            merged.chain_entries_segment.last(),
            page.chain_entries_segment.first(),
        ) {
            if last_prev.seq.checked_add(1) != Some(first_next.seq) {
                return Err(rollback_err(format!(
                    "discontinuous audit_log entry seq across paginated pages (expected {}, got {})",
                    last_prev.seq.saturating_add(1),
                    first_next.seq
                )));
            }
            if !constant_time_eq_digest(&first_next.prev_hash, &last_prev.entry_hash) {
                return Err(rollback_err(format!(
                    "audit_log prev_hash continuity break across paginated pages at seq {}",
                    first_next.seq
                )));
            }
        }
        merged
            .chain_entries_segment
            .extend(page.chain_entries_segment);

        if prev_has_more_checkpoints && page.checkpoints.is_empty() {
            return Err(rollback_err(
                "server indicated has_more_checkpoints=true but returned empty subsequent page",
            ));
        }
        if let (Some(last_cp), Some(first_next_cp)) =
            (merged.checkpoints.last(), page.checkpoints.first())
        {
            if last_cp.checkpoint_id.checked_add(1) != Some(first_next_cp.checkpoint_id) {
                return Err(rollback_err(format!(
                    "discontinuous audit checkpoint_id across paginated pages (expected {}, got {})",
                    last_cp.checkpoint_id.saturating_add(1),
                    first_next_cp.checkpoint_id
                )));
            }
            let last_hash = decode_hex_32(&last_cp.checkpoint_hash_hex, "checkpoint_hash_hex")?;
            let next_prev_hash = decode_hex_32(
                &first_next_cp.prev_checkpoint_hash_hex,
                "prev_checkpoint_hash_hex",
            )?;
            if !constant_time_eq_digest(&next_prev_hash, &last_hash) {
                return Err(rollback_err(format!(
                    "audit checkpoint prev_checkpoint_hash continuity break across paginated pages at checkpoint_id {}",
                    first_next_cp.checkpoint_id
                )));
            }
        }
        merged.checkpoints.extend(page.checkpoints);

        merged.has_more_entries = page.has_more_entries;
        merged.has_more_checkpoints = page.has_more_checkpoints;
    }

    Ok(merged)
}

#[allow(clippy::too_many_lines)]
async fn run_audit_checkpoint_command_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    opts: &AuditCheckpointCommandOpts<'_>,
) -> Result<AuditCheckpointVerifyOutput, CliError> {
    let AuditCheckpointCommandOpts {
        pin_file_arg,
        anchor_file_arg,
        verifying_key_b64_arg,
        device_id_arg,
        passphrase_stdin,
        totp_stdin,
        mode,
    } = *opts;
    let (allow_update_pin, require_latest_checkpoint) = match mode {
        AuditCheckpointMode::Verify { update_pin } => (update_pin, false),
        AuditCheckpointMode::Pin => (true, true),
    };
    let pin_path: PathBuf = match pin_file_arg {
        Some(p) => p.to_path_buf(),
        None => ctx.store.config_dir().join(AUDIT_CHECKPOINT_PIN_FILENAME),
    };

    // Load local pin and external anchor BEFORE network I/O (rejecting symlinks & malformed inputs).
    let existing_pin_opt = load_local_pin_file(&pin_path, ctx.api.base_url())?;
    let external_anchor_opt = anchor_file_arg
        .map(parse_external_anchor_file)
        .transpose()?;

    // Pre-validate explicit `--verifying-key-b64` against existing local pin and Format 3 anchor.
    let explicit_vk = verifying_key_b64_arg
        .map(|raw| decode_verifying_key_b64(raw, "--verifying-key-b64"))
        .transpose()?;
    if let (Some(exp_vk), Some((pin, _))) = (&explicit_vk, &existing_pin_opt) {
        let pin_vk = decode_verifying_key_b64(
            &pin.checkpoint_verifying_key_b64,
            "pin.checkpoint_verifying_key_b64",
        )?;
        if !constant_time_eq_digest(exp_vk.as_bytes(), pin_vk.as_bytes()) {
            return Err(rollback_err(
                "--verifying-key-b64 does not match locally pinned checkpoint_verifying_key_b64",
            ));
        }
    }
    if let (Some(exp_vk), Some(ext_vk_b64)) = (
        &explicit_vk,
        external_anchor_opt
            .as_ref()
            .and_then(ParsedAnchor::verifying_key_b64),
    ) {
        let ext_vk = decode_verifying_key_b64(ext_vk_b64, "anchor.checkpoint_verifying_key_b64")?;
        if !constant_time_eq_digest(exp_vk.as_bytes(), ext_vk.as_bytes()) {
            return Err(rollback_err(
                "--verifying-key-b64 does not match --anchor-file checkpoint_verifying_key_b64",
            ));
        }
    }
    if let (Some((pin, _)), Some(ext_vk_b64)) = (
        &existing_pin_opt,
        external_anchor_opt
            .as_ref()
            .and_then(ParsedAnchor::verifying_key_b64),
    ) {
        let pin_vk = decode_verifying_key_b64(
            &pin.checkpoint_verifying_key_b64,
            "pin.checkpoint_verifying_key_b64",
        )?;
        let ext_vk = decode_verifying_key_b64(ext_vk_b64, "anchor.checkpoint_verifying_key_b64")?;
        if !constant_time_eq_digest(pin_vk.as_bytes(), ext_vk.as_bytes()) {
            return Err(rollback_err(
                "local pin checkpoint_verifying_key_b64 does not match --anchor-file checkpoint_verifying_key_b64",
            ));
        }
    }

    // Unlock active v3 DPoP device FIRST, then acquire fresh TOTP step-up assertion.
    let device_id = resolve_device_id(session, device_id_arg)?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, passphrase_stdin)?;
    if !keypair_handle.with_lock(|kp| kp.has_signing_key()) {
        keypair_handle.purge_now();
        ctx.api.clear_dpop_signer();
        return Err(CliError::Config(
            "GET /v1/admin/audit-log/checkpoint requires a v3 Ed25519 DPoP device keystore"
                .to_owned(),
        ));
    }
    if let Err(err) = ensure_step_up(ctx, session, totp_stdin).await {
        keypair_handle.purge_now();
        ctx.api.clear_dpop_signer();
        return Err(err);
    }

    // Select single atomic REPEATABLE READ query parameters covering both pin & external anchor.
    let (since_seq, anchor_checkpoint_id, since_checkpoint_id) =
        match (&existing_pin_opt, &external_anchor_opt) {
            (None, None) => (None, None, None),
            (Some((_, pin_anchor)), None) => (
                Some(pin_anchor.head_seq()),
                Some(pin_anchor.checkpoint_id()),
                Some(pin_anchor.checkpoint_id()),
            ),
            (None, Some(ext_anchor)) => (
                Some(ext_anchor.head_seq()),
                Some(ext_anchor.checkpoint_id()),
                Some(ext_anchor.checkpoint_id()),
            ),
            (Some((_, pin_anchor)), Some(ext_anchor)) => {
                if pin_anchor.checkpoint_id() == ext_anchor.checkpoint_id()
                    && (pin_anchor.head_seq() != ext_anchor.head_seq()
                        || pin_anchor.signer_key_id() != ext_anchor.signer_key_id()
                        || !constant_time_eq_digest(
                            &pin_anchor.checkpoint_hash(),
                            &ext_anchor.checkpoint_hash(),
                        )
                        || !constant_time_eq_digest(
                            &pin_anchor.head_entry_hash(),
                            &ext_anchor.head_entry_hash(),
                        ))
                {
                    keypair_handle.purge_now();
                    return Err(rollback_err(format!(
                        "local pin and external anchor disagree at checkpoint_id {}",
                        pin_anchor.checkpoint_id()
                    )));
                }
                let min_cp = pin_anchor.checkpoint_id().min(ext_anchor.checkpoint_id());
                let min_seq = pin_anchor.head_seq().min(ext_anchor.head_seq());
                (Some(min_seq), Some(min_cp), Some(min_cp))
            }
        };

    let snapshot = match fetch_paginated_audit_checkpoint_snapshot(
        &ctx.api,
        &session.access_token,
        session.step_up_token.as_ref(),
        since_seq,
        anchor_checkpoint_id,
        since_checkpoint_id,
        1_000,
        1_000,
    )
    .await
    {
        Ok(snap) => snap,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err);
        }
    };
    keypair_handle.purge_now();

    // Determine trusted Ed25519 verifying key: explicit CLI flag > existing local pin >
    // external anchor pin VK > initial TOFU from server snapshot.
    let trusted_vk = if let Some(vk) = explicit_vk {
        vk
    } else if let Some((ref pin, _)) = existing_pin_opt {
        decode_verifying_key_b64(
            &pin.checkpoint_verifying_key_b64,
            "pin.checkpoint_verifying_key_b64",
        )?
    } else if let Some(ext_vk_b64) = external_anchor_opt
        .as_ref()
        .and_then(ParsedAnchor::verifying_key_b64)
    {
        decode_verifying_key_b64(ext_vk_b64, "anchor.checkpoint_verifying_key_b64")?
    } else {
        decode_verifying_key_b64(
            &snapshot.checkpoint_verifying_key_b64,
            "checkpoint_verifying_key_b64",
        )?
    };

    // Unconditionally cross-check Format 3 `--anchor-file` verifying key against `trusted_vk`.
    if let Some(ext_vk_b64) = external_anchor_opt
        .as_ref()
        .and_then(ParsedAnchor::verifying_key_b64)
    {
        let ext_vk = decode_verifying_key_b64(ext_vk_b64, "anchor.checkpoint_verifying_key_b64")?;
        if !constant_time_eq_digest(ext_vk.as_bytes(), trusted_vk.as_bytes()) {
            return Err(rollback_err(
                "--anchor-file checkpoint_verifying_key_b64 does not match trusted audit verifying key",
            ));
        }
    }

    // Execute full snapshot + chain + anchor verification BEFORE any local pin write!
    match (&existing_pin_opt, &external_anchor_opt) {
        (None, None) => {
            if snapshot.anchor_checkpoint.is_some() || snapshot.anchor_head_entry_hash_hex.is_some()
            {
                return Err(rollback_err(
                    "server unexpectedly returned anchor fields for an unanchored genesis audit checkpoint fetch",
                ));
            }
            verify_audit_checkpoint_snapshot_against_anchor(&snapshot, &trusted_vk, None)?;
        }
        (Some((_, pin_anchor)), None) => {
            let signed_anchor =
                resolve_parsed_anchor_to_signed(pin_anchor, &snapshot, &trusted_vk)?;
            verify_audit_checkpoint_snapshot_against_anchor(
                &snapshot,
                &trusted_vk,
                Some(&signed_anchor),
            )?;
        }
        (None, Some(ext_anchor)) => {
            let signed_anchor =
                resolve_parsed_anchor_to_signed(ext_anchor, &snapshot, &trusted_vk)?;
            verify_audit_checkpoint_snapshot_against_anchor(
                &snapshot,
                &trusted_vk,
                Some(&signed_anchor),
            )?;
        }
        (Some((_, pin_anchor)), Some(ext_anchor)) => {
            let (earlier, later) = if pin_anchor.checkpoint_id() <= ext_anchor.checkpoint_id() {
                (pin_anchor, ext_anchor)
            } else {
                (ext_anchor, pin_anchor)
            };
            let earlier_signed = resolve_parsed_anchor_to_signed(earlier, &snapshot, &trusted_vk)?;
            verify_audit_checkpoint_snapshot_against_anchor(
                &snapshot,
                &trusted_vk,
                Some(&earlier_signed),
            )?;
            // Unconditionally verify `later` (including when `later.checkpoint_id() == earlier.checkpoint_id()`)
            // so a forged `--anchor-file` can never bypass signature or 11-field equality checks!
            let later_signed = verify_secondary_anchor_in_snapshot(later, &snapshot, &trusted_vk)?;
            if later_signed.checkpoint_id == earlier_signed.checkpoint_id
                && !checkpoints_equal_ct(&earlier_signed, &later_signed)
            {
                return Err(rollback_err(format!(
                    "local pin and external anchor conflict at checkpoint_id {}",
                    earlier_signed.checkpoint_id
                )));
            }
        }
    }

    if require_latest_checkpoint && snapshot.latest_checkpoint.is_none() {
        return Err(CliError::Config(
            "server has not captured any audit log checkpoints yet".to_owned(),
        ));
    }

    // Only write/update local pin AFTER 100% of cryptographic and chain checks succeeded!
    let mut pin_updated = false;
    if allow_update_pin && let Some(ref latest) = snapshot.latest_checkpoint {
        if let Some((ref old_pin, _)) = existing_pin_opt
            && (latest.checkpoint_id < old_pin.last_verified_checkpoint_id
                || latest.head_seq < old_pin.last_verified_head_seq)
        {
            return Err(rollback_err(format!(
                "refusing to regress local audit checkpoint pin ({} -> {})",
                old_pin.last_verified_checkpoint_id, latest.checkpoint_id
            )));
        }

        let should_write = match existing_pin_opt.as_ref() {
            None => true,
            Some((old_pin, _)) => {
                latest.checkpoint_id > old_pin.last_verified_checkpoint_id
                    || old_pin.last_verified_checkpoint.is_none()
            }
        };
        if should_write {
            let new_pin = AuditCheckpointPinFile {
                version: AUDIT_CHECKPOINT_PIN_SCHEMA_VERSION,
                server_url: normalize_server_url(ctx.api.base_url()).to_owned(),
                checkpoint_verifying_key_b64: snapshot.checkpoint_verifying_key_b64.clone(),
                signer_key_id: latest.signer_key_id.clone(),
                last_verified_checkpoint_id: latest.checkpoint_id,
                last_verified_head_seq: latest.head_seq,
                last_verified_head_entry_hash_hex: latest.head_entry_hash_hex.clone(),
                last_verified_checkpoint_hash_hex: latest.checkpoint_hash_hex.clone(),
                updated_at: ctx.now(),
                last_verified_checkpoint: Some(latest.clone()),
            };
            let encoded = serde_json::to_vec_pretty(&new_pin).map_err(|_| {
                CliError::Serialization("failed to serialize audit checkpoint pin file".to_owned())
            })?;
            write_secure_file_atomic(&pin_path, &encoded)?;
            pin_updated = true;
        }
    }

    let output = AuditCheckpointVerifyOutput {
        status: if require_latest_checkpoint {
            "pinned".to_owned()
        } else {
            "verified".to_owned()
        },
        server_url: sanitize_url_for_display(ctx.api.base_url()),
        signer_key_id: snapshot.signer_key_id,
        checkpoint_verifying_key_b64: snapshot.checkpoint_verifying_key_b64,
        head_seq: snapshot.head_seq,
        verified_checkpoint_id: snapshot.latest_checkpoint.as_ref().map(|c| c.checkpoint_id),
        verified_checkpoint_hash_hex: snapshot
            .latest_checkpoint
            .as_ref()
            .map(|c| c.checkpoint_hash_hex.clone()),
        verified_head_entry_hash_hex: snapshot
            .latest_checkpoint
            .as_ref()
            .map(|c| c.head_entry_hash_hex.clone()),
        verified_checkpoints_count: snapshot.checkpoints.len(),
        verified_chain_entries_count: snapshot.chain_entries_segment.len(),
        previous_pinned_checkpoint_id: existing_pin_opt
            .as_ref()
            .map(|(p, _)| p.last_verified_checkpoint_id),
        external_anchor_checkpoint_id: external_anchor_opt
            .as_ref()
            .map(ParsedAnchor::checkpoint_id),
        pin_file_path: (pin_updated || existing_pin_opt.is_some())
            .then(|| pin_path.display().to_string()),
        pin_updated,
    };

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        let cp_label = output
            .verified_checkpoint_id
            .map_or_else(|| "none".to_owned(), |id| id.to_string());
        writeln!(
            ctx.stdout,
            "Audit checkpoint {}: server={} signer_key_id={} head_seq={} checkpoint_id={} checkpoints_verified={} entries_verified={} pin_updated={}",
            output.status,
            sanitize_terminal_text(&output.server_url),
            sanitize_terminal_text(&output.signer_key_id),
            output.head_seq,
            cp_label,
            output.verified_checkpoints_count,
            output.verified_chain_entries_count,
            output.pin_updated,
        )?;
    }

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use veil_crypto::{
        Ed25519SigningKey, MemoryLockPolicy, UnsignedAuditCheckpoint, sign_audit_checkpoint,
    };
    use veil_server::audit::{
        AuditLogEntry as ServerAuditLogEntry, GENESIS_AUDIT_HASH as SERVER_GENESIS_HASH,
        NewAuditEvent, compute_audit_entry_hash as server_compute_audit_entry_hash,
    };

    #[test]
    fn cli_audit_entry_hash_is_byte_identical_to_veil_server() {
        let now = truncate_to_micros(Utc::now());
        let event = NewAuditEvent::new(
            now,
            veil_core::UserId::new("usr_admin_1").unwrap(),
            "resource_blob_commitment_commit",
            "allow",
            "COMMITTED",
            serde_json::json!({
                "z_key": 42,
                "a_key": ["x", "y", {"b": true, "a": null}],
                "nested": {"k2": "v2", "k1": "v1"}
            }),
        )
        .with_device(Some(veil_core::DeviceId::new("dev_admin_1").unwrap()))
        .with_workspace(Some(
            veil_core::WorkspaceId::new("ws_11111111-1111-4111-8111-111111111111").unwrap(),
        ))
        .with_resource(Some(veil_core::ResourceId::new("res_doc_1").unwrap()));

        let srv_entry = ServerAuditLogEntry::from_event(1, SERVER_GENESIS_HASH, event);
        let srv_hash = server_compute_audit_entry_hash(&srv_entry);
        assert_eq!(srv_hash, srv_entry.entry_hash);

        // Round-trip through JSON to mirror wire deserialization into CLI AuditLogEntryDto.
        let json = serde_json::to_vec(&srv_entry).unwrap();
        let cli_entry: AuditLogEntryDto = serde_json::from_slice(&json).unwrap();
        let cli_hash = compute_audit_entry_hash(&cli_entry);
        assert_eq!(cli_hash, srv_hash);

        verify_audit_chain_segment(std::slice::from_ref(&cli_entry), 1, GENESIS_AUDIT_HASH)
            .unwrap();

        // Mutating any metadata value must fail closed with ERR_AUDIT_ROLLBACK_DETECTED.
        let mut tampered = cli_entry;
        tampered.metadata_json = serde_json::json!({"tampered": true});
        let err = verify_audit_chain_segment(&[tampered], 1, GENESIS_AUDIT_HASH).unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));
    }

    #[test]
    fn parse_external_anchor_json_supports_all_three_formats_and_rejects_garbage() {
        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let vk = sk.verifying_key().unwrap();
        let now = truncate_to_micros(Utc::now());
        let signed = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 1,
                head_seq: 10,
                head_entry_hash: [0x11u8; 32],
                prev_checkpoint_hash: [0u8; 32],
                captured_at_micros: now.timestamp_micros(),
                signer_key_id: "audit-ckpt-v1".to_owned(),
            },
            &sk,
        )
        .unwrap();

        // Format 1: S3 WORM / witness SignedAuditCheckpoint JSON.
        let worm_json = serde_json::to_vec(&signed).unwrap();
        let parsed1 = parse_external_anchor_json(&worm_json).unwrap();
        assert_eq!(parsed1.checkpoint_id(), 1);
        assert_eq!(parsed1.head_seq(), 10);

        // Format 2: AuditCheckpointDto JSON.
        let dto = AuditCheckpointDto {
            format_version: AUDIT_CHECKPOINT_FORMAT_VERSION,
            signature_algorithm: "ed25519".to_owned(),
            checkpoint_id: 1,
            head_seq: 10,
            head_entry_hash_hex: hex::encode(signed.head_entry_hash),
            prev_checkpoint_hash_hex: hex::encode(signed.prev_checkpoint_hash),
            checkpoint_hash_hex: hex::encode(signed.checkpoint_hash),
            captured_at: now,
            captured_at_micros: now.timestamp_micros(),
            signer_key_id: "audit-ckpt-v1".to_owned(),
            signature_b64: BASE64_STANDARD.encode(signed.signature.as_bytes()),
            pq_signature_b64: None,
            external_anchor_uri: Some(
                "s3://bucket/audit-checkpoints/ckpt_00000000000000000001.json".to_owned(),
            ),
            external_anchor_receipt: Some("etag-1".to_owned()),
        };
        let dto_json = serde_json::to_vec(&dto).unwrap();
        let parsed2 = parse_external_anchor_json(&dto_json).unwrap();
        assert_eq!(parsed2.checkpoint_id(), 1);

        // Format 3: AuditCheckpointPinFile JSON.
        let pin = AuditCheckpointPinFile {
            version: AUDIT_CHECKPOINT_PIN_SCHEMA_VERSION,
            server_url: "https://veil.example".to_owned(),
            checkpoint_verifying_key_b64: BASE64_STANDARD.encode(vk.as_bytes()),
            signer_key_id: "audit-ckpt-v1".to_owned(),
            last_verified_checkpoint_id: 1,
            last_verified_head_seq: 10,
            last_verified_head_entry_hash_hex: hex::encode(signed.head_entry_hash),
            last_verified_checkpoint_hash_hex: hex::encode(signed.checkpoint_hash),
            updated_at: now,
            last_verified_checkpoint: Some(dto),
        };
        let pin_json = serde_json::to_vec(&pin).unwrap();
        let parsed3 = parse_external_anchor_json(&pin_json).unwrap();
        assert_eq!(parsed3.checkpoint_id(), 1);

        // Garbage JSON fails closed with InvalidInput.
        assert!(matches!(
            parse_external_anchor_json(br#"{"foo":"bar"}"#),
            Err(CliError::InvalidInput(_))
        ));
        let _ = Uuid::new_v4();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unanchored_genesis_snapshot_rejects_omitted_or_truncated_chain_and_checkpoints() {
        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let vk = sk.verifying_key().unwrap();
        let now = truncate_to_micros(Utc::now());

        let make_entry = |seq: i64, prev_hash: [u8; 32]| -> AuditLogEntryDto {
            let ev = NewAuditEvent::new(
                now,
                veil_core::UserId::new("usr_admin_genesis").unwrap(),
                "audit_test_action",
                "allow",
                "OK",
                serde_json::json!({ "seq": seq }),
            );
            let srv = ServerAuditLogEntry::from_event(seq, prev_hash, ev);
            serde_json::from_slice(&serde_json::to_vec(&srv).unwrap()).unwrap()
        };

        let e1 = make_entry(1, GENESIS_AUDIT_HASH);
        let e2 = make_entry(2, e1.entry_hash);
        let e3 = make_entry(3, e2.entry_hash);

        let cp1 = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 1,
                head_seq: 2,
                head_entry_hash: e2.entry_hash,
                prev_checkpoint_hash: [0u8; 32],
                captured_at_micros: now.timestamp_micros(),
                signer_key_id: "audit-ckpt-v1".to_owned(),
            },
            &sk,
        )
        .unwrap();
        let cp2 = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 2,
                head_seq: 3,
                head_entry_hash: e3.entry_hash,
                prev_checkpoint_hash: cp1.checkpoint_hash,
                captured_at_micros: now.timestamp_micros(),
                signer_key_id: "audit-ckpt-v1".to_owned(),
            },
            &sk,
        )
        .unwrap();

        let to_dto = |cp: &SignedAuditCheckpoint| AuditCheckpointDto {
            format_version: cp.format_version,
            signature_algorithm: cp.signature_algorithm.as_str().to_owned(),
            checkpoint_id: cp.checkpoint_id,
            head_seq: cp.head_seq,
            head_entry_hash_hex: hex::encode(cp.head_entry_hash),
            prev_checkpoint_hash_hex: hex::encode(cp.prev_checkpoint_hash),
            checkpoint_hash_hex: hex::encode(cp.checkpoint_hash),
            captured_at: now,
            captured_at_micros: cp.captured_at_micros,
            signer_key_id: cp.signer_key_id.clone(),
            signature_b64: BASE64_STANDARD.encode(cp.signature.as_bytes()),
            pq_signature_b64: None,
            external_anchor_uri: None,
            external_anchor_receipt: None,
        };
        let cp1_dto = to_dto(&cp1);
        let cp2_dto = to_dto(&cp2);

        let valid_genesis = AuditCheckpointSnapshotResponseDto {
            checkpoint_verifying_key_b64: BASE64_STANDARD.encode(vk.as_bytes()),
            signer_key_id: "audit-ckpt-v1".to_owned(),
            head_seq: 3,
            latest_checkpoint: Some(cp2_dto.clone()),
            anchor_checkpoint: None,
            anchor_head_entry_hash_hex: None,
            checkpoints: vec![cp1_dto.clone(), cp2_dto.clone()],
            chain_entries_segment: vec![e1, e2, e3.clone()],
            has_more_entries: false,
            has_more_checkpoints: false,
        };
        verify_audit_checkpoint_snapshot_against_anchor(&valid_genesis, &vk, None).unwrap();

        // 1. Empty chain_entries_segment when head_seq > 0 -> REJECTED!
        let mut empty_chain = valid_genesis.clone();
        empty_chain.chain_entries_segment.clear();
        let err =
            verify_audit_checkpoint_snapshot_against_anchor(&empty_chain, &vk, None).unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));

        // 2. Prefix-truncated chain_entries_segment starting at seq > 1 -> REJECTED!
        let mut truncated_chain = valid_genesis.clone();
        truncated_chain.chain_entries_segment = vec![e3];
        let err = verify_audit_checkpoint_snapshot_against_anchor(&truncated_chain, &vk, None)
            .unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));

        // 3. Empty checkpoints when latest_checkpoint is Some -> REJECTED!
        let mut empty_cps = valid_genesis.clone();
        empty_cps.checkpoints.clear();
        let err =
            verify_audit_checkpoint_snapshot_against_anchor(&empty_cps, &vk, None).unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));

        // 4. Non-genesis checkpoints starting at checkpoint_id > 1 -> REJECTED!
        let mut non_genesis_cps = valid_genesis.clone();
        non_genesis_cps.checkpoints = vec![cp2_dto.clone()];
        let err = verify_audit_checkpoint_snapshot_against_anchor(&non_genesis_cps, &vk, None)
            .unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));

        // 5. H-1: Anchored snapshot with anchor.head_seq < snapshot.head_seq and EMPTY chain_entries_segment -> REJECTED!
        let mut anchored_empty_seg = valid_genesis.clone();
        anchored_empty_seg.anchor_checkpoint = Some(cp1_dto.clone());
        anchored_empty_seg.anchor_head_entry_hash_hex = Some(hex::encode(cp1.head_entry_hash));
        anchored_empty_seg.checkpoints = vec![cp2_dto];
        anchored_empty_seg.chain_entries_segment.clear();
        let err =
            verify_audit_checkpoint_snapshot_against_anchor(&anchored_empty_seg, &vk, Some(&cp1))
                .unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));

        // 6. H-2: Incomplete paginated snapshot (`has_more_entries` or `has_more_checkpoints`) -> REJECTED!
        let mut incomplete_entries = valid_genesis.clone();
        incomplete_entries.has_more_entries = true;
        let err = verify_audit_checkpoint_snapshot_against_anchor(&incomplete_entries, &vk, None)
            .unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));

        let mut incomplete_cps = valid_genesis;
        incomplete_cps.has_more_checkpoints = true;
        let err = verify_audit_checkpoint_snapshot_against_anchor(&incomplete_cps, &vk, None)
            .unwrap_err();
        assert!(err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED));
    }
}
