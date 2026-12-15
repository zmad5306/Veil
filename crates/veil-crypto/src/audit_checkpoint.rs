//! Canonical binary transcript codec, domain-separated `SHA-256` chain hashing,
//! `SecretBuffer`-backed `Ed25519` signing, and strict verifier for ADR-005 §3.5.4
//! `SignedAuditCheckpoint`.
//!
//! # Security Properties
//! - Deterministic 9-field big-endian binary transcript with a raw 25-byte NUL-terminated
//!   domain separator (`b"veil-v1-audit-checkpoint\0"`).
//! - Domain-separated chain digest:
//!   `checkpoint_hash = SHA-256(b"veil-v1-audit-checkpoint-hash\0" || canonical_transcript)`.
//! - Signing operates strictly over `canonical_transcript` (NOT `checkpoint_hash`) using
//!   [`Ed25519SigningKey::sign`] inside swap-pinned [`crate::memory::SecretBuffer`] memory
//!   with active stack-frame scrubbing via [`crate::envelope::scrub_stack_frame`].
//! - All hash and zero-array comparisons use [`subtle::ConstantTimeEq`].
//! - All `Ed25519` verifications use [`Ed25519VerifyingKey::verify_strict`], rejecting
//!   non-canonical `S >= L`, non-canonical `R`, and weak/small-order public keys.
//! - Phase-2 hybrid `ed25519-mldsa65` (`sig_alg == 2`) fails closed in Phase 1 with
//!   [`CryptoError::UnsupportedFormat`].

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::envelope::append_len_prefixed;
use crate::error::CryptoError;
use crate::roster::BinaryCursor;
use crate::signing::{
    ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
    SigningAlgorithm,
};

/// Canonical transcript format version for [`SignedAuditCheckpoint`] (ADR-005 §3.5.4).
pub const AUDIT_CHECKPOINT_FORMAT_VERSION: u16 = 1;

/// Verbatim domain separator for [`SignedAuditCheckpoint`] signing transcripts
/// (ADR-005 §2.3, §3.5.4 — 25 bytes, raw, trailing NUL, no length prefix).
pub const AUDIT_CHECKPOINT_DOMAIN: &[u8] = b"veil-v1-audit-checkpoint\0";

/// Verbatim domain separator for [`SignedAuditCheckpoint`] `checkpoint_hash` chain links
/// (ADR-005 §2.3, §3.5.4 — 30 bytes, raw, trailing NUL, no length prefix).
pub const AUDIT_CHECKPOINT_HASH_DOMAIN: &[u8] = b"veil-v1-audit-checkpoint-hash\0";

/// Unsigned input builder for [`sign_audit_checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedAuditCheckpoint {
    /// Strictly monotonic checkpoint sequence number (`>= 1`).
    pub checkpoint_id: u64,
    /// `audit_log.seq` snapshot head (`>= 1`).
    pub head_seq: i64,
    /// `audit_log.entry_hash` at `head_seq`.
    pub head_entry_hash: [u8; 32],
    /// All-zero `[0u8; 32]` iff `checkpoint_id == 1`; otherwise `checkpoint_hash` of
    /// `checkpoint_id - 1`.
    pub prev_checkpoint_hash: [u8; 32],
    /// UTC Unix timestamp in microseconds (from `truncate_to_micros(now)`).
    pub captured_at_micros: i64,
    /// Key identifier of the audit checkpoint signing key (non-empty UTF-8).
    pub signer_key_id: String,
}

/// Signed tamper-evident audit-log checkpoint (ADR-005 §3.5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditCheckpoint {
    /// Canonical transcript format version (MUST be `1`).
    pub format_version: u16,
    /// Signing algorithm (`Ed25519` in Phase 1; reserved `Ed25519MlDsa65` for Phase 2).
    pub signature_algorithm: SigningAlgorithm,
    /// Strictly monotonic checkpoint sequence number (`>= 1`).
    pub checkpoint_id: u64,
    /// `audit_log.seq` snapshot head (`>= 1`).
    pub head_seq: i64,
    /// `audit_log.entry_hash` at `head_seq`.
    pub head_entry_hash: [u8; 32],
    /// All-zero `[0u8; 32]` iff `checkpoint_id == 1`; otherwise `checkpoint_hash` of
    /// `checkpoint_id - 1`.
    pub prev_checkpoint_hash: [u8; 32],
    /// UTC Unix timestamp in microseconds (from `truncate_to_micros(now)`).
    pub captured_at_micros: i64,
    /// Key identifier of the audit checkpoint signing key (non-empty UTF-8).
    pub signer_key_id: String,
    /// Domain-separated chain digest:
    /// `SHA-256(b"veil-v1-audit-checkpoint-hash\0" || canonical_transcript)`.
    pub checkpoint_hash: [u8; 32],
    /// RFC 8032 `Ed25519` signature over the canonical 9-field binary transcript
    /// (NOT over `checkpoint_hash`).
    pub signature: Ed25519Signature,
    /// Reserved Phase-2 `ML-DSA-65` signature (`None` iff `Ed25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<Vec<u8>>,
}

impl SignedAuditCheckpoint {
    /// Encodes this checkpoint's canonical 9-field transcript and computes its canonical
    /// `checkpoint_hash`.
    pub fn compute_hash(&self) -> Result<[u8; 32], CryptoError> {
        let transcript = encode_audit_checkpoint_transcript(self)?;
        Ok(compute_audit_checkpoint_hash(&transcript))
    }
}

fn check_pq_signature_slot(
    sig_alg: SigningAlgorithm,
    pq_signature: Option<&[u8]>,
) -> Result<(), CryptoError> {
    sig_alg.ensure_phase1_supported()?;
    if pq_signature.is_some() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "pq_signature must be None when signature_algorithm is ed25519".to_owned(),
        ));
    }
    Ok(())
}

fn validate_prev_checkpoint_hash(
    checkpoint_id: u64,
    prev_checkpoint_hash: &[u8; 32],
) -> Result<(), CryptoError> {
    let prev_is_zero = bool::from(prev_checkpoint_hash.ct_eq(&[0u8; 32]));
    if checkpoint_id == 1 && !prev_is_zero {
        return Err(CryptoError::EnvelopeValidationFailed(
            "genesis audit checkpoint (checkpoint_id == 1) must have all-zero prev_checkpoint_hash"
                .to_owned(),
        ));
    }
    if checkpoint_id > 1 && prev_is_zero {
        return Err(CryptoError::EnvelopeValidationFailed(
            "non-genesis audit checkpoint (checkpoint_id > 1) must not have all-zero prev_checkpoint_hash"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_checkpoint_fields(checkpoint: &SignedAuditCheckpoint) -> Result<(), CryptoError> {
    if checkpoint.format_version != AUDIT_CHECKPOINT_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported audit checkpoint format_version {} (expected {AUDIT_CHECKPOINT_FORMAT_VERSION})",
            checkpoint.format_version
        )));
    }
    check_pq_signature_slot(
        checkpoint.signature_algorithm,
        checkpoint.pq_signature.as_deref(),
    )?;
    if checkpoint.checkpoint_id == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "audit checkpoint checkpoint_id must be >= 1".to_owned(),
        ));
    }
    if checkpoint.head_seq <= 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "audit checkpoint head_seq must be >= 1".to_owned(),
        ));
    }
    validate_prev_checkpoint_hash(checkpoint.checkpoint_id, &checkpoint.prev_checkpoint_hash)?;
    if checkpoint.signer_key_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "audit checkpoint signer_key_id must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// Computes `SHA-256(b"veil-v1-audit-checkpoint-hash\0" || canonical_transcript)` (ADR-005 §3.5.4).
#[must_use]
pub fn compute_audit_checkpoint_hash(canonical_transcript: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_CHECKPOINT_HASH_DOMAIN);
    hasher.update(canonical_transcript);
    hasher.finalize().into()
}

/// Validates and encodes a [`SignedAuditCheckpoint`] into its canonical ADR-005 §3.5.4
/// 9-field big-endian binary signing transcript.
pub fn encode_audit_checkpoint_transcript(
    checkpoint: &SignedAuditCheckpoint,
) -> Result<Vec<u8>, CryptoError> {
    validate_checkpoint_fields(checkpoint)?;

    let capacity = AUDIT_CHECKPOINT_DOMAIN.len()
        + 2
        + 1
        + 8
        + 8
        + 32
        + 32
        + 8
        + 8
        + checkpoint.signer_key_id.len();
    let mut out = Vec::with_capacity(capacity);

    out.extend_from_slice(AUDIT_CHECKPOINT_DOMAIN);
    out.extend_from_slice(&checkpoint.format_version.to_be_bytes());
    out.push(checkpoint.signature_algorithm.wire_id());
    out.extend_from_slice(&checkpoint.checkpoint_id.to_be_bytes());
    out.extend_from_slice(&checkpoint.head_seq.to_be_bytes());
    out.extend_from_slice(&checkpoint.head_entry_hash);
    out.extend_from_slice(&checkpoint.prev_checkpoint_hash);
    out.extend_from_slice(&checkpoint.captured_at_micros.to_be_bytes());
    append_len_prefixed(&mut out, checkpoint.signer_key_id.as_bytes());

    Ok(out)
}

/// Decodes a canonical ADR-005 §3.5.4 binary transcript back into a [`SignedAuditCheckpoint`],
/// computing `checkpoint_hash = compute_audit_checkpoint_hash(canonical_payload)` and enforcing
/// all structural and Phase-1 invariants.
pub fn decode_audit_checkpoint_transcript(
    canonical_payload: &[u8],
    signature: Ed25519Signature,
    pq_signature: Option<Vec<u8>>,
) -> Result<SignedAuditCheckpoint, CryptoError> {
    let mut cursor = BinaryCursor::new(canonical_payload);
    let domain = cursor.read_exact(AUDIT_CHECKPOINT_DOMAIN.len())?;
    if domain != AUDIT_CHECKPOINT_DOMAIN {
        return Err(CryptoError::MalformedStream(
            "audit checkpoint transcript domain separator mismatch".to_owned(),
        ));
    }

    let format_version = cursor.read_u16_be()?;
    if format_version != AUDIT_CHECKPOINT_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported audit checkpoint format_version {format_version} (expected {AUDIT_CHECKPOINT_FORMAT_VERSION})"
        )));
    }

    let signature_algorithm = SigningAlgorithm::from_wire_id(cursor.read_u8()?)?;
    check_pq_signature_slot(signature_algorithm, pq_signature.as_deref())?;

    let checkpoint_id = cursor.read_u64_be()?;
    let head_seq = cursor.read_i64_be()?;
    let head_entry_hash = cursor.read_array::<32>()?;
    let prev_checkpoint_hash = cursor.read_array::<32>()?;
    let captured_at_micros = cursor.read_i64_be()?;
    let signer_key_id = cursor.read_len_prefixed_utf8("signer_key_id")?;
    cursor.ensure_eof()?;

    let checkpoint = SignedAuditCheckpoint {
        format_version,
        signature_algorithm,
        checkpoint_id,
        head_seq,
        head_entry_hash,
        prev_checkpoint_hash,
        captured_at_micros,
        signer_key_id,
        checkpoint_hash: compute_audit_checkpoint_hash(canonical_payload),
        signature,
        pq_signature,
    };
    validate_checkpoint_fields(&checkpoint)?;
    Ok(checkpoint)
}

fn build_unsigned_checkpoint(unsigned: UnsignedAuditCheckpoint) -> SignedAuditCheckpoint {
    SignedAuditCheckpoint {
        format_version: AUDIT_CHECKPOINT_FORMAT_VERSION,
        signature_algorithm: SigningAlgorithm::Ed25519,
        checkpoint_id: unsigned.checkpoint_id,
        head_seq: unsigned.head_seq,
        head_entry_hash: unsigned.head_entry_hash,
        prev_checkpoint_hash: unsigned.prev_checkpoint_hash,
        captured_at_micros: unsigned.captured_at_micros,
        signer_key_id: unsigned.signer_key_id,
        checkpoint_hash: [0u8; 32],
        signature: Ed25519Signature::from_bytes([0u8; ED25519_SIGNATURE_LEN]),
        pq_signature: None,
    }
}

/// Validates and signs an [`UnsignedAuditCheckpoint`] with an [`Ed25519SigningKey`]
/// inside swap-pinned [`crate::memory::SecretBuffer`] memory with stack scrubbing.
///
/// The `Ed25519` signature covers the canonical 9-field transcript (NOT `checkpoint_hash`).
pub fn sign_audit_checkpoint(
    unsigned: UnsignedAuditCheckpoint,
    signing_key: &Ed25519SigningKey,
) -> Result<SignedAuditCheckpoint, CryptoError> {
    let mut checkpoint = build_unsigned_checkpoint(unsigned);
    let transcript = encode_audit_checkpoint_transcript(&checkpoint)?;
    checkpoint.checkpoint_hash = compute_audit_checkpoint_hash(&transcript);
    checkpoint.signature = signing_key.sign(&transcript)?;
    Ok(checkpoint)
}

/// Strictly verifies a [`SignedAuditCheckpoint`] against `signer_vk`:
/// 1. Validates all transcript invariants and Phase-1 `pq_signature` slot rules.
/// 2. Recomputes `compute_audit_checkpoint_hash(&transcript)` and verifies constant-time
///    equality with `checkpoint.checkpoint_hash` via [`subtle::ConstantTimeEq`].
/// 3. Strictly verifies `checkpoint.signature` over the canonical transcript via
///    [`Ed25519VerifyingKey::verify_strict`].
///
/// Returns the verified `checkpoint_hash`.
pub fn verify_audit_checkpoint(
    checkpoint: &SignedAuditCheckpoint,
    signer_vk: &Ed25519VerifyingKey,
) -> Result<[u8; 32], CryptoError> {
    let transcript = encode_audit_checkpoint_transcript(checkpoint)?;
    let computed_hash = compute_audit_checkpoint_hash(&transcript);
    if !bool::from(computed_hash.ct_eq(&checkpoint.checkpoint_hash)) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "audit checkpoint checkpoint_hash mismatch".to_owned(),
        ));
    }
    signer_vk.verify_strict(&transcript, &checkpoint.signature)?;
    Ok(computed_hash)
}

/// Verifies a genesis (`prev == None`) or consecutive (`prev == Some(p)`)
/// [`SignedAuditCheckpoint`] transition (ADR-005 §3.5.4) and returns `next`'s verified
/// `checkpoint_hash`.
///
/// # Preconditions
/// When `prev` is `Some(p)`, the caller MUST have already cryptographically verified `p`
/// (or loaded `p` from a trusted verified anchor). This function validates `p`'s structural
/// invariants and `checkpoint_hash` integrity, strict `checkpoint_id` increment (`prev + 1`),
/// strictly advancing `head_seq` (`next.head_seq > prev.head_seq`), constant-time
/// `prev_checkpoint_hash` linkage, and `next`'s full signature and hash via
/// [`verify_audit_checkpoint`].
pub fn verify_audit_checkpoint_transition(
    prev: Option<&SignedAuditCheckpoint>,
    next: &SignedAuditCheckpoint,
    signer_vk: &Ed25519VerifyingKey,
) -> Result<[u8; 32], CryptoError> {
    let next_hash = verify_audit_checkpoint(next, signer_vk)?;
    match prev {
        None => {
            if next.checkpoint_id != 1 {
                return Err(CryptoError::SequenceMismatch {
                    expected: 1,
                    actual: next.checkpoint_id,
                });
            }
        }
        Some(prev_cp) => {
            let prev_hash = prev_cp.compute_hash()?;
            if !bool::from(prev_hash.ct_eq(&prev_cp.checkpoint_hash)) {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "previous audit checkpoint checkpoint_hash mismatch".to_owned(),
                ));
            }
            let expected_id = prev_cp
                .checkpoint_id
                .checked_add(1)
                .ok_or(CryptoError::SequenceOverflow)?;
            if next.checkpoint_id != expected_id {
                return Err(CryptoError::SequenceMismatch {
                    expected: expected_id,
                    actual: next.checkpoint_id,
                });
            }
            if next.head_seq <= prev_cp.head_seq {
                return Err(CryptoError::EnvelopeValidationFailed(format!(
                    "audit checkpoint head_seq must strictly advance: prev={}, next={}",
                    prev_cp.head_seq, next.head_seq
                )));
            }
            if !bool::from(next.prev_checkpoint_hash.ct_eq(&prev_hash)) {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "audit checkpoint prev_checkpoint_hash does not match previous checkpoint_hash"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(next_hash)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::memory::{MemoryLockPolicy, SecretBuffer};
    use crate::signing::{ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ML_DSA_65_SIGNATURE_LEN};

    type CheckpointMutator = (&'static str, fn(&mut SignedAuditCheckpoint));

    fn fixed_signing_key(seed_byte: u8) -> Ed25519SigningKey {
        let seed_buf =
            SecretBuffer::with_policy([seed_byte; ED25519_SEED_LEN], MemoryLockPolicy::BestEffort)
                .unwrap();
        Ed25519SigningKey::from_secret_buffer(seed_buf).unwrap()
    }

    fn sample_genesis_unsigned() -> UnsignedAuditCheckpoint {
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 100,
            head_entry_hash: [0x12u8; 32],
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: 1_765_432_100_123_456,
            signer_key_id: "audit-ckpt-k1".to_owned(),
        }
    }

    fn sample_chained_unsigned(prev_hash: [u8; 32]) -> UnsignedAuditCheckpoint {
        UnsignedAuditCheckpoint {
            checkpoint_id: 2,
            head_seq: 205,
            head_entry_hash: [0x34u8; 32],
            prev_checkpoint_hash: prev_hash,
            captured_at_micros: 1_765_432_400_654_321,
            signer_key_id: "audit-ckpt-k1".to_owned(),
        }
    }

    fn hand_encode_checkpoint(cp: &SignedAuditCheckpoint) -> Vec<u8> {
        let mut expected = Vec::new();
        expected.extend_from_slice(b"veil-v1-audit-checkpoint\0");
        expected.extend_from_slice(&cp.format_version.to_be_bytes());
        expected.push(cp.signature_algorithm.wire_id());
        expected.extend_from_slice(&cp.checkpoint_id.to_be_bytes());
        expected.extend_from_slice(&cp.head_seq.to_be_bytes());
        expected.extend_from_slice(&cp.head_entry_hash);
        expected.extend_from_slice(&cp.prev_checkpoint_hash);
        expected.extend_from_slice(&cp.captured_at_micros.to_be_bytes());
        expected.extend_from_slice(&(cp.signer_key_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(cp.signer_key_id.as_bytes());
        expected
    }

    fn hand_hash_transcript(transcript: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"veil-v1-audit-checkpoint-hash\0");
        hasher.update(transcript);
        hasher.finalize().into()
    }

    #[test]
    fn domain_constants_match_adr_005_verbatim() {
        assert_eq!(AUDIT_CHECKPOINT_FORMAT_VERSION, 1);
        assert_eq!(AUDIT_CHECKPOINT_DOMAIN, b"veil-v1-audit-checkpoint\0");
        assert_eq!(AUDIT_CHECKPOINT_DOMAIN.len(), 25);
        assert_eq!(AUDIT_CHECKPOINT_DOMAIN[24], 0x00);

        assert_eq!(
            AUDIT_CHECKPOINT_HASH_DOMAIN,
            b"veil-v1-audit-checkpoint-hash\0"
        );
        assert_eq!(AUDIT_CHECKPOINT_HASH_DOMAIN.len(), 30);
        assert_eq!(AUDIT_CHECKPOINT_HASH_DOMAIN[29], 0x00);
    }

    #[test]
    fn golden_transcript_hash_signature_and_round_trip() {
        let sk = fixed_signing_key(0x19);
        let vk = sk.verifying_key().unwrap();

        let cp1 = sign_audit_checkpoint(sample_genesis_unsigned(), &sk).unwrap();
        let encoded = encode_audit_checkpoint_transcript(&cp1).unwrap();
        let expected = hand_encode_checkpoint(&cp1);
        assert_eq!(encoded, expected);

        let expected_hash = hand_hash_transcript(&expected);
        assert_eq!(cp1.checkpoint_hash, expected_hash);
        assert_eq!(compute_audit_checkpoint_hash(&expected), expected_hash);
        assert_eq!(cp1.compute_hash().unwrap(), expected_hash);

        // Signature must be over canonical transcript, NOT over checkpoint_hash.
        vk.verify_strict(&expected, &cp1.signature).unwrap();
        assert!(matches!(
            vk.verify_strict(&cp1.checkpoint_hash, &cp1.signature),
            Err(CryptoError::InvalidSignature(_))
        ));

        let decoded = decode_audit_checkpoint_transcript(&encoded, cp1.signature, None).unwrap();
        assert_eq!(decoded, cp1);

        let verified_hash = verify_audit_checkpoint(&cp1, &vk).unwrap();
        assert_eq!(verified_hash, expected_hash);
    }

    #[test]
    fn purged_signing_key_fails_closed() {
        let mut sk = fixed_signing_key(0x29);
        sk.purge();
        assert!(matches!(
            sign_audit_checkpoint(sample_genesis_unsigned(), &sk),
            Err(CryptoError::SecretPurged)
        ));
    }

    #[test]
    fn single_bit_mutation_on_every_field_breaks_hash_and_verification() {
        let sk = fixed_signing_key(0x39);
        let vk = sk.verifying_key().unwrap();
        let other_vk = fixed_signing_key(0x3A).verifying_key().unwrap();

        let cp1 = sign_audit_checkpoint(sample_genesis_unsigned(), &sk).unwrap();
        let cp2 = sign_audit_checkpoint(sample_chained_unsigned(cp1.checkpoint_hash), &sk).unwrap();
        verify_audit_checkpoint(&cp2, &vk).unwrap();

        // Wrong verifying key.
        assert!(matches!(
            verify_audit_checkpoint(&cp2, &other_vk),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Mutating ONLY checkpoint_hash (valid signature on transcript) -> EnvelopeValidationFailed.
        let mut tampered_hash = cp2.clone();
        tampered_hash.checkpoint_hash[0] ^= 0x01;
        assert!(matches!(
            verify_audit_checkpoint(&tampered_hash, &vk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Mutating ONLY signature -> InvalidSignature.
        let mut tampered_sig = cp2.clone();
        let mut sig_bytes = *tampered_sig.signature.as_bytes();
        sig_bytes[63] ^= 0x01;
        tampered_sig.signature = Ed25519Signature::from_bytes(sig_bytes);
        assert!(matches!(
            verify_audit_checkpoint(&tampered_sig, &vk),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Mutating each transcript field changes checkpoint_hash AND breaks signature verification
        // even if an attacker also recomputes checkpoint_hash.
        let mutations: [CheckpointMutator; 6] = [
            ("checkpoint_id", |c| c.checkpoint_id += 1),
            ("head_seq", |c| c.head_seq += 1),
            ("head_entry_hash", |c| c.head_entry_hash[7] ^= 0x01),
            ("prev_checkpoint_hash", |c| {
                c.prev_checkpoint_hash[7] ^= 0x01;
            }),
            ("captured_at_micros", |c| c.captured_at_micros ^= 0x01),
            ("signer_key_id", |c| c.signer_key_id.push('z')),
        ];

        for (label, mutate) in mutations {
            let mut mutated = cp2.clone();
            mutate(&mut mutated);
            let new_hash = mutated.compute_hash().unwrap();
            assert_ne!(
                new_hash, cp2.checkpoint_hash,
                "mutating {label} must change checkpoint_hash"
            );
            // Without updating checkpoint_hash -> EnvelopeValidationFailed.
            assert!(
                matches!(
                    verify_audit_checkpoint(&mutated, &vk),
                    Err(CryptoError::EnvelopeValidationFailed(_))
                ),
                "mutating {label} without updating hash should fail with EnvelopeValidationFailed"
            );
            // Even with updated checkpoint_hash -> InvalidSignature.
            mutated.checkpoint_hash = new_hash;
            assert!(
                matches!(
                    verify_audit_checkpoint(&mutated, &vk),
                    Err(CryptoError::InvalidSignature(_))
                ),
                "mutating {label} with recomputed hash must fail with InvalidSignature"
            );
        }
    }

    #[test]
    fn rejects_malleable_s_ge_l_non_canonical_r_and_weak_public_keys() {
        const L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];

        let sk = fixed_signing_key(0x59);
        let vk = sk.verifying_key().unwrap();
        let cp = sign_audit_checkpoint(sample_genesis_unsigned(), &sk).unwrap();

        // Malleable S' = S + L (mod 2^256).
        let mut malleable = *cp.signature.as_bytes();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(malleable[32 + i]) + u16::from(L_LE[i]) + carry;
            #[allow(clippy::cast_possible_truncation)]
            {
                malleable[32 + i] = (sum & 0xff) as u8;
            }
            carry = sum >> 8;
        }
        let mut malleable_cp = cp.clone();
        malleable_cp.signature = Ed25519Signature::from_bytes(malleable);
        assert!(matches!(
            verify_audit_checkpoint(&malleable_cp, &vk),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Non-canonical R (y = 2^255 - 19).
        let mut non_canon_r = *cp.signature.as_bytes();
        non_canon_r[0] = 0xed;
        for b in &mut non_canon_r[1..31] {
            *b = 0xff;
        }
        non_canon_r[31] = 0x7f;
        let mut non_canon_cp = cp;
        non_canon_cp.signature = Ed25519Signature::from_bytes(non_canon_r);
        let err = verify_audit_checkpoint(&non_canon_cp, &vk).unwrap_err();
        assert!(
            matches!(err, CryptoError::InvalidSignature(ref msg) if msg.contains("non-canonical")),
            "expected non-canonical R rejection, got {err:?}"
        );

        // All 10 small-order / torsion / negative-zero Ed25519 public keys + ZIP-215 non-canonical keys.
        let bad_pks = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ];
        for hex_pk in bad_pks {
            let bytes = hex::decode(hex_pk).unwrap();
            let arr: [u8; ED25519_PUBLIC_KEY_LEN] = bytes.as_slice().try_into().unwrap();
            assert!(
                matches!(
                    Ed25519VerifyingKey::try_from_bytes(arr),
                    Err(CryptoError::InvalidPublicKey(_))
                ),
                "expected InvalidPublicKey for {hex_pk}"
            );
        }
    }

    #[test]
    fn rejects_phase2_sig_alg_unknown_sig_alg_and_spurious_pq_signature() {
        let sk = fixed_signing_key(0x69);
        let vk = sk.verifying_key().unwrap();
        let cp = sign_audit_checkpoint(sample_genesis_unsigned(), &sk).unwrap();
        let valid_bytes = encode_audit_checkpoint_transcript(&cp).unwrap();

        // sig_alg == 2 -> UnsupportedFormat in encode, verify, decode (checked before pq_signature).
        let mut pq_alg = cp.clone();
        pq_alg.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
        assert!(matches!(
            encode_audit_checkpoint_transcript(&pq_alg),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        assert!(matches!(
            verify_audit_checkpoint(&pq_alg, &vk),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        pq_alg.pq_signature = Some(vec![0u8; ML_DSA_65_SIGNATURE_LEN]);
        assert!(matches!(
            encode_audit_checkpoint_transcript(&pq_alg),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        assert!(matches!(
            verify_audit_checkpoint(&pq_alg, &vk),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        let mut pq_wire = valid_bytes.clone();
        pq_wire[AUDIT_CHECKPOINT_DOMAIN.len() + 2] = 2;
        assert!(matches!(
            decode_audit_checkpoint_transcript(&pq_wire, cp.signature, None),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        // Unknown sig_alg wire IDs (0, 3, 255) -> UnsupportedFormat.
        for bad_alg in [0u8, 3u8, 255u8] {
            let mut bad_wire = valid_bytes.clone();
            bad_wire[AUDIT_CHECKPOINT_DOMAIN.len() + 2] = bad_alg;
            assert!(matches!(
                decode_audit_checkpoint_transcript(&bad_wire, cp.signature, None),
                Err(CryptoError::UnsupportedFormat(_))
            ));
        }

        // Non-null pq_signature with Ed25519 -> EnvelopeValidationFailed in encode, verify, decode.
        for pq_sig in [vec![], vec![0xCDu8; ML_DSA_65_SIGNATURE_LEN]] {
            let mut spurious = cp.clone();
            spurious.pq_signature = Some(pq_sig.clone());
            assert!(matches!(
                encode_audit_checkpoint_transcript(&spurious),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
            assert!(matches!(
                verify_audit_checkpoint(&spurious, &vk),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
            assert!(matches!(
                decode_audit_checkpoint_transcript(&valid_bytes, cp.signature, Some(pq_sig)),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
        }
    }

    #[test]
    fn enforces_prev_checkpoint_hash_biconditional_head_seq_and_captured_at_micros_range() {
        let sk = fixed_signing_key(0x79);
        let vk = sk.verifying_key().unwrap();

        // checkpoint_id == 1 with non-zero prev_checkpoint_hash -> rejected.
        let mut bad_genesis = sample_genesis_unsigned();
        bad_genesis.prev_checkpoint_hash[31] = 0x01;
        assert!(matches!(
            sign_audit_checkpoint(bad_genesis.clone(), &sk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        let bad_genesis_cp = build_unsigned_checkpoint(bad_genesis);
        let bad_genesis_raw = hand_encode_checkpoint(&bad_genesis_cp);
        assert!(matches!(
            decode_audit_checkpoint_transcript(&bad_genesis_raw, bad_genesis_cp.signature, None),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // checkpoint_id > 1 with all-zero prev_checkpoint_hash -> rejected.
        let mut bad_chained = sample_chained_unsigned([0u8; 32]);
        bad_chained.checkpoint_id = 2;
        assert!(matches!(
            sign_audit_checkpoint(bad_chained.clone(), &sk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        let bad_chained_cp = build_unsigned_checkpoint(bad_chained);
        let bad_chained_raw = hand_encode_checkpoint(&bad_chained_cp);
        assert!(matches!(
            decode_audit_checkpoint_transcript(&bad_chained_raw, bad_chained_cp.signature, None),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // checkpoint_id == 0 -> rejected.
        let mut zero_id = sample_genesis_unsigned();
        zero_id.checkpoint_id = 0;
        assert!(matches!(
            sign_audit_checkpoint(zero_id, &sk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // head_seq <= 0 (0, -1, i64::MIN) -> rejected in sign, encode, decode.
        for bad_seq in [0i64, -1i64, i64::MIN] {
            let mut u = sample_genesis_unsigned();
            u.head_seq = bad_seq;
            assert!(matches!(
                sign_audit_checkpoint(u.clone(), &sk),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
            let bad_cp = build_unsigned_checkpoint(u);
            let raw = hand_encode_checkpoint(&bad_cp);
            assert!(matches!(
                decode_audit_checkpoint_transcript(&raw, bad_cp.signature, None),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
        }

        // Empty signer_key_id -> rejected.
        let mut empty_key = sample_genesis_unsigned();
        empty_key.signer_key_id.clear();
        assert!(matches!(
            sign_audit_checkpoint(empty_key, &sk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // captured_at_micros allows ALL i64 values (0, -1, i64::MIN, i64::MAX, positive).
        for ts in [0i64, -1i64, i64::MIN, i64::MAX, 1_700_000_000_123_456i64] {
            let mut u = sample_genesis_unsigned();
            u.captured_at_micros = ts;
            let signed = sign_audit_checkpoint(u, &sk).unwrap();
            let encoded = encode_audit_checkpoint_transcript(&signed).unwrap();
            let decoded =
                decode_audit_checkpoint_transcript(&encoded, signed.signature, None).unwrap();
            assert_eq!(decoded, signed);
            assert_eq!(decoded.captured_at_micros, ts);
            verify_audit_checkpoint(&signed, &vk).unwrap();
        }
    }

    #[test]
    fn rejects_bad_format_domain_truncation_trailing_utf8_and_oom() {
        let sk = fixed_signing_key(0x89);
        let vk = sk.verifying_key().unwrap();
        let cp = sign_audit_checkpoint(sample_genesis_unsigned(), &sk).unwrap();
        let valid_bytes = encode_audit_checkpoint_transcript(&cp).unwrap();

        // Bad format_version -> UnsupportedFormat.
        for bad_ver in [0u16, 2u16, u16::MAX] {
            let mut c = cp.clone();
            c.format_version = bad_ver;
            assert!(matches!(
                encode_audit_checkpoint_transcript(&c),
                Err(CryptoError::UnsupportedFormat(_))
            ));
            assert!(matches!(
                verify_audit_checkpoint(&c, &vk),
                Err(CryptoError::UnsupportedFormat(_))
            ));
            let mut raw = valid_bytes.clone();
            let ver_offset = AUDIT_CHECKPOINT_DOMAIN.len();
            raw[ver_offset..ver_offset + 2].copy_from_slice(&bad_ver.to_be_bytes());
            assert!(matches!(
                decode_audit_checkpoint_transcript(&raw, cp.signature, None),
                Err(CryptoError::UnsupportedFormat(_))
            ));
        }

        // Bad domain -> MalformedStream.
        let mut bad_domain = valid_bytes.clone();
        bad_domain[0] ^= 0x01;
        assert!(matches!(
            decode_audit_checkpoint_transcript(&bad_domain, cp.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));
        let mut missing_nul = valid_bytes.clone();
        missing_nul[24] = b'!';
        assert!(matches!(
            decode_audit_checkpoint_transcript(&missing_nul, cp.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));

        // Truncated at EVERY boundary -> TruncatedStream.
        for cut in 0..valid_bytes.len() {
            assert!(
                matches!(
                    decode_audit_checkpoint_transcript(&valid_bytes[..cut], cp.signature, None),
                    Err(CryptoError::TruncatedStream)
                ),
                "truncation at {cut} must fail with TruncatedStream"
            );
        }

        // Trailing bytes -> MalformedStream.
        let mut trailing = valid_bytes.clone();
        trailing.push(0x00);
        assert!(matches!(
            decode_audit_checkpoint_transcript(&trailing, cp.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));

        // Crafted u64::MAX length prefix on signer_key_id -> TruncatedStream (zero OOM).
        let mut oom_attempt = valid_bytes.clone();
        let signer_len_offset = AUDIT_CHECKPOINT_DOMAIN.len() + 2 + 1 + 8 + 8 + 32 + 32 + 8;
        oom_attempt[signer_len_offset..signer_len_offset + 8]
            .copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(
            decode_audit_checkpoint_transcript(&oom_attempt, cp.signature, None),
            Err(CryptoError::TruncatedStream)
        ));

        // Invalid UTF-8 in signer_key_id -> MalformedStream.
        let mut bad_utf8 = valid_bytes;
        let signer_bytes_start = signer_len_offset + 8;
        bad_utf8[signer_bytes_start] = 0xFF;
        bad_utf8[signer_bytes_start + 1] = 0xFE;
        assert!(matches!(
            decode_audit_checkpoint_transcript(&bad_utf8, cp.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));
    }

    #[test]
    fn verify_audit_checkpoint_transition_enforces_chain_continuity_and_rejections() {
        let sk = fixed_signing_key(0x99);
        let vk = sk.verifying_key().unwrap();

        let cp1 = sign_audit_checkpoint(sample_genesis_unsigned(), &sk).unwrap();
        let cp2 = sign_audit_checkpoint(sample_chained_unsigned(cp1.checkpoint_hash), &sk).unwrap();
        let cp3 = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 3,
                head_seq: 300,
                head_entry_hash: [0x56u8; 32],
                prev_checkpoint_hash: cp2.checkpoint_hash,
                captured_at_micros: 1_765_432_700_000_000,
                signer_key_id: "audit-ckpt-k1".to_owned(),
            },
            &sk,
        )
        .unwrap();

        // Valid genesis and consecutive transitions.
        assert_eq!(
            verify_audit_checkpoint_transition(None, &cp1, &vk).unwrap(),
            cp1.checkpoint_hash
        );
        assert_eq!(
            verify_audit_checkpoint_transition(Some(&cp1), &cp2, &vk).unwrap(),
            cp2.checkpoint_hash
        );
        assert_eq!(
            verify_audit_checkpoint_transition(Some(&cp2), &cp3, &vk).unwrap(),
            cp3.checkpoint_hash
        );

        // prev == None with checkpoint_id != 1 -> SequenceMismatch.
        assert!(matches!(
            verify_audit_checkpoint_transition(None, &cp2, &vk),
            Err(CryptoError::SequenceMismatch {
                expected: 1,
                actual: 2
            })
        ));

        // Skipped checkpoint_id (1 -> 3) -> SequenceMismatch.
        assert!(matches!(
            verify_audit_checkpoint_transition(Some(&cp1), &cp3, &vk),
            Err(CryptoError::SequenceMismatch {
                expected: 2,
                actual: 3
            })
        ));

        // Non-advancing head_seq (equal or regressed) -> EnvelopeValidationFailed.
        for bad_seq in [cp1.head_seq, cp1.head_seq - 1] {
            let bad_next = sign_audit_checkpoint(
                UnsignedAuditCheckpoint {
                    checkpoint_id: 2,
                    head_seq: bad_seq,
                    head_entry_hash: [0x77u8; 32],
                    prev_checkpoint_hash: cp1.checkpoint_hash,
                    captured_at_micros: 1_765_432_500_000_000,
                    signer_key_id: "audit-ckpt-k1".to_owned(),
                },
                &sk,
            )
            .unwrap();
            assert!(matches!(
                verify_audit_checkpoint_transition(Some(&cp1), &bad_next, &vk),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
        }

        // Wrong prev_checkpoint_hash linkage -> EnvelopeValidationFailed.
        let mut wrong_prev_hash = cp1.checkpoint_hash;
        wrong_prev_hash[0] ^= 0x01;
        let forked_cp2 = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 2,
                head_seq: 250,
                head_entry_hash: [0x88u8; 32],
                prev_checkpoint_hash: wrong_prev_hash,
                captured_at_micros: 1_765_432_500_000_000,
                signer_key_id: "audit-ckpt-k1".to_owned(),
            },
            &sk,
        )
        .unwrap();
        assert!(matches!(
            verify_audit_checkpoint_transition(Some(&cp1), &forked_cp2, &vk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // SequenceOverflow when prev.checkpoint_id == u64::MAX.
        let max_prev = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: u64::MAX,
                head_seq: 50,
                head_entry_hash: [0x99u8; 32],
                prev_checkpoint_hash: [0xAAu8; 32],
                captured_at_micros: 1_765_432_500_000_000,
                signer_key_id: "audit-ckpt-k1".to_owned(),
            },
            &sk,
        )
        .unwrap();
        assert!(matches!(
            verify_audit_checkpoint_transition(Some(&max_prev), &cp2, &vk),
            Err(CryptoError::SequenceOverflow)
        ));

        // Corrupted prev.checkpoint_hash -> EnvelopeValidationFailed.
        let mut corrupted_prev = cp1;
        corrupted_prev.checkpoint_hash[0] ^= 0xFF;
        assert!(matches!(
            verify_audit_checkpoint_transition(Some(&corrupted_prev), &cp2, &vk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }

    #[test]
    fn serde_json_round_trip_omits_none_pq_signature() {
        let sk = fixed_signing_key(0xA9);
        let cp = sign_audit_checkpoint(sample_genesis_unsigned(), &sk).unwrap();
        let json = serde_json::to_string(&cp).unwrap();
        assert!(
            !json.contains("pq_signature"),
            "None pq_signature must be omitted from JSON: {json}"
        );
        let restored: SignedAuditCheckpoint = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, cp);
    }
}
