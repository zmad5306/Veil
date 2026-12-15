//! Canonical binary transcript codec, device-key signing, and strict `Ed25519` verifier
//! for ADR-005 §3.5.1 `BlobFreshnessCommitment`.
//!
//! # Security Properties
//! - Deterministic big-endian binary transcript with `u64` big-endian length prefixes for
//!   UTF-8 strings and a raw 24-byte NUL-terminated domain separator (`b"veil-v1-blob-commitment\0"`).
//! - Signing uses [`Ed25519SigningKey::sign`] or [`ed25519_sign_with_packed_v3`], operating
//!   exclusively inside swap-pinned [`SecretBuffer`] memory, zeroizing transient signing
//!   state, and scrubbing the active stack frame via [`crate::envelope::scrub_stack_frame`].
//! - All hash zero-checks use [`subtle::ConstantTimeEq`].
//! - All `Ed25519` verifications use [`Ed25519VerifyingKey::verify_strict`], rejecting
//!   non-canonical `S >= L`, non-canonical `R`, and weak/small-order public keys.
//! - Phase-2 hybrid `ed25519-mldsa65` (`sig_alg == 2`) fails closed in Phase 1 with
//!   [`CryptoError::UnsupportedFormat`].

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::envelope::append_len_prefixed;
use crate::error::CryptoError;
use crate::memory::SecretBuffer;
use crate::roster::BinaryCursor;
use crate::signing::{
    ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
    SigningAlgorithm, ed25519_sign_with_packed_v3,
};

/// Canonical transcript format version for [`SignedBlobFreshnessCommitment`] (ADR-005 §3.5.1).
pub const BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION: u16 = 1;

/// Verbatim domain separator for [`SignedBlobFreshnessCommitment`] signing transcripts
/// (ADR-005 §2.3, §3.5.1 — 24 bytes, raw, trailing NUL, no length prefix).
pub const BLOB_FRESHNESS_COMMITMENT_DOMAIN: &[u8] = b"veil-v1-blob-commitment\0";

/// Unsigned input builder for [`sign_blob_freshness_commitment`] and
/// [`sign_blob_freshness_commitment_with_packed_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedBlobFreshnessCommitment {
    /// Opaque workspace identifier (non-empty UTF-8).
    pub workspace_id: String,
    /// Opaque resource identifier (non-empty UTF-8).
    pub resource_id: String,
    /// Monotonic workspace/resource key version (`>= 1`).
    pub key_version: u32,
    /// Monotonic resource revision counter (`>= 1`).
    pub revision: u64,
    /// Opaque blind-storage blob identifier (`current_blob_id`, non-empty UTF-8).
    pub blob_id: String,
    /// `SHA-256` digest of the exact ciphertext wire bytes stored at `blob_id`.
    pub blob_sha256: [u8; 32],
    /// `SHA-256` digest of the immediately preceding committed ciphertext (`[0u8; 32]` iff
    /// `revision == 1` or one-time legacy backfill when prior `current_blob_sha256` was `NULL`).
    pub prev_blob_sha256: [u8; 32],
    /// Verified `WorkspaceAuthorityStatement` sequence number (`>= 1`) proving writer role.
    pub authority_seq: u64,
    /// User identifier of the signing writer (non-empty UTF-8).
    pub signer_user_id: String,
    /// Signer's account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer's device roster sequence number (`>= 1`; always device-signed by `DSK_d`).
    pub signer_roster_seq: u64,
    /// Opaque device identifier of the signing device (non-empty UTF-8).
    pub signer_device_id: String,
}

/// Signed blind-storage blob freshness commitment (ADR-005 §3.5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBlobFreshnessCommitment {
    /// Canonical transcript format version (MUST be `1`).
    pub format_version: u16,
    /// Signing algorithm (`Ed25519` in Phase 1; reserved `Ed25519MlDsa65` for Phase 2).
    pub signature_algorithm: SigningAlgorithm,
    /// Opaque workspace identifier (non-empty UTF-8).
    pub workspace_id: String,
    /// Opaque resource identifier (non-empty UTF-8).
    pub resource_id: String,
    /// Monotonic workspace/resource key version (`>= 1`).
    pub key_version: u32,
    /// Monotonic resource revision counter (`>= 1`).
    pub revision: u64,
    /// Opaque blind-storage blob identifier (`current_blob_id`, non-empty UTF-8).
    pub blob_id: String,
    /// `SHA-256` digest of the exact ciphertext wire bytes stored at `blob_id`.
    pub blob_sha256: [u8; 32],
    /// `SHA-256` digest of the immediately preceding committed ciphertext (`[0u8; 32]` iff
    /// `revision == 1` or one-time legacy backfill when prior `current_blob_sha256` was `NULL`).
    pub prev_blob_sha256: [u8; 32],
    /// Verified `WorkspaceAuthorityStatement` sequence number (`>= 1`) proving writer role.
    pub authority_seq: u64,
    /// User identifier of the signing writer (non-empty UTF-8).
    pub signer_user_id: String,
    /// Signer's account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer's device roster sequence number (`>= 1`; always device-signed by `DSK_d`).
    pub signer_roster_seq: u64,
    /// Opaque device identifier of the signing device (non-empty UTF-8).
    pub signer_device_id: String,
    /// RFC 8032 `Ed25519` signature over the canonical 15-field binary transcript.
    pub signature: Ed25519Signature,
    /// Reserved Phase-2 `ML-DSA-65` signature (`None` iff `Ed25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<Vec<u8>>,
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

fn validate_prev_blob_sha256_for_revision(
    revision: u64,
    prev_blob_sha256: &[u8; 32],
) -> Result<(), CryptoError> {
    if revision == 1 && !bool::from(prev_blob_sha256.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment at revision 1 must have all-zero prev_blob_sha256"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_commitment_fields(
    commitment: &SignedBlobFreshnessCommitment,
) -> Result<(), CryptoError> {
    if commitment.format_version != BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported blob freshness commitment format_version {} (expected {BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION})",
            commitment.format_version
        )));
    }
    check_pq_signature_slot(
        commitment.signature_algorithm,
        commitment.pq_signature.as_deref(),
    )?;
    if commitment.workspace_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment workspace_id must not be empty".to_owned(),
        ));
    }
    if commitment.resource_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment resource_id must not be empty".to_owned(),
        ));
    }
    if commitment.key_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment key_version must be >= 1".to_owned(),
        ));
    }
    if commitment.revision == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment revision must be >= 1".to_owned(),
        ));
    }
    if commitment.blob_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment blob_id must not be empty".to_owned(),
        ));
    }
    validate_prev_blob_sha256_for_revision(commitment.revision, &commitment.prev_blob_sha256)?;
    if commitment.authority_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment authority_seq must be >= 1".to_owned(),
        ));
    }
    if commitment.signer_user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment signer_user_id must not be empty".to_owned(),
        ));
    }
    if commitment.signer_root_generation == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment signer_root_generation must be >= 1".to_owned(),
        ));
    }
    if commitment.signer_roster_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment signer_roster_seq must be >= 1".to_owned(),
        ));
    }
    if commitment.signer_device_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "blob freshness commitment signer_device_id must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// Validates and encodes a [`SignedBlobFreshnessCommitment`] into its canonical ADR-005 §3.5.1
/// 15-field big-endian binary signing transcript.
pub fn encode_blob_freshness_commitment_transcript(
    commitment: &SignedBlobFreshnessCommitment,
) -> Result<Vec<u8>, CryptoError> {
    validate_commitment_fields(commitment)?;

    let capacity = BLOB_FRESHNESS_COMMITMENT_DOMAIN.len()
        + 2
        + 1
        + 8
        + commitment.workspace_id.len()
        + 8
        + commitment.resource_id.len()
        + 4
        + 8
        + 8
        + commitment.blob_id.len()
        + 32
        + 32
        + 8
        + 8
        + commitment.signer_user_id.len()
        + 8
        + 8
        + 8
        + commitment.signer_device_id.len();
    let mut out = Vec::with_capacity(capacity);

    out.extend_from_slice(BLOB_FRESHNESS_COMMITMENT_DOMAIN);
    out.extend_from_slice(&commitment.format_version.to_be_bytes());
    out.push(commitment.signature_algorithm.wire_id());
    append_len_prefixed(&mut out, commitment.workspace_id.as_bytes());
    append_len_prefixed(&mut out, commitment.resource_id.as_bytes());
    out.extend_from_slice(&commitment.key_version.to_be_bytes());
    out.extend_from_slice(&commitment.revision.to_be_bytes());
    append_len_prefixed(&mut out, commitment.blob_id.as_bytes());
    out.extend_from_slice(&commitment.blob_sha256);
    out.extend_from_slice(&commitment.prev_blob_sha256);
    out.extend_from_slice(&commitment.authority_seq.to_be_bytes());
    append_len_prefixed(&mut out, commitment.signer_user_id.as_bytes());
    out.extend_from_slice(&commitment.signer_root_generation.to_be_bytes());
    out.extend_from_slice(&commitment.signer_roster_seq.to_be_bytes());
    append_len_prefixed(&mut out, commitment.signer_device_id.as_bytes());

    Ok(out)
}

/// Decodes a canonical ADR-005 §3.5.1 binary transcript back into a
/// [`SignedBlobFreshnessCommitment`], enforcing all structural and Phase-1 invariants.
pub fn decode_blob_freshness_commitment_transcript(
    canonical_payload: &[u8],
    signature: Ed25519Signature,
    pq_signature: Option<Vec<u8>>,
) -> Result<SignedBlobFreshnessCommitment, CryptoError> {
    let mut cursor = BinaryCursor::new(canonical_payload);
    let domain = cursor.read_exact(BLOB_FRESHNESS_COMMITMENT_DOMAIN.len())?;
    if domain != BLOB_FRESHNESS_COMMITMENT_DOMAIN {
        return Err(CryptoError::MalformedStream(
            "blob freshness commitment transcript domain separator mismatch".to_owned(),
        ));
    }

    let format_version = cursor.read_u16_be()?;
    if format_version != BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported blob freshness commitment format_version {format_version} (expected {BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION})"
        )));
    }

    let signature_algorithm = SigningAlgorithm::from_wire_id(cursor.read_u8()?)?;
    check_pq_signature_slot(signature_algorithm, pq_signature.as_deref())?;

    let workspace_id = cursor.read_len_prefixed_utf8("workspace_id")?;
    let resource_id = cursor.read_len_prefixed_utf8("resource_id")?;
    let key_version = cursor.read_u32_be()?;
    let revision = cursor.read_u64_be()?;
    let blob_id = cursor.read_len_prefixed_utf8("blob_id")?;
    let blob_sha256 = cursor.read_array::<32>()?;
    let prev_blob_sha256 = cursor.read_array::<32>()?;
    let authority_seq = cursor.read_u64_be()?;
    let signer_user_id = cursor.read_len_prefixed_utf8("signer_user_id")?;
    let signer_root_generation = cursor.read_u64_be()?;
    let signer_roster_seq = cursor.read_u64_be()?;
    let signer_device_id = cursor.read_len_prefixed_utf8("signer_device_id")?;
    cursor.ensure_eof()?;

    let commitment = SignedBlobFreshnessCommitment {
        format_version,
        signature_algorithm,
        workspace_id,
        resource_id,
        key_version,
        revision,
        blob_id,
        blob_sha256,
        prev_blob_sha256,
        authority_seq,
        signer_user_id,
        signer_root_generation,
        signer_roster_seq,
        signer_device_id,
        signature,
        pq_signature,
    };
    validate_commitment_fields(&commitment)?;
    Ok(commitment)
}

fn build_unsigned_commitment(
    unsigned: UnsignedBlobFreshnessCommitment,
) -> SignedBlobFreshnessCommitment {
    SignedBlobFreshnessCommitment {
        format_version: BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: unsigned.workspace_id,
        resource_id: unsigned.resource_id,
        key_version: unsigned.key_version,
        revision: unsigned.revision,
        blob_id: unsigned.blob_id,
        blob_sha256: unsigned.blob_sha256,
        prev_blob_sha256: unsigned.prev_blob_sha256,
        authority_seq: unsigned.authority_seq,
        signer_user_id: unsigned.signer_user_id,
        signer_root_generation: unsigned.signer_root_generation,
        signer_roster_seq: unsigned.signer_roster_seq,
        signer_device_id: unsigned.signer_device_id,
        signature: Ed25519Signature::from_bytes([0u8; ED25519_SIGNATURE_LEN]),
        pq_signature: None,
    }
}

/// Validates and signs an [`UnsignedBlobFreshnessCommitment`] using an [`Ed25519SigningKey`]
/// (`DSK_d`) inside swap-pinned [`SecretBuffer`] memory with stack scrubbing.
pub fn sign_blob_freshness_commitment(
    unsigned: UnsignedBlobFreshnessCommitment,
    signing_key: &Ed25519SigningKey,
) -> Result<SignedBlobFreshnessCommitment, CryptoError> {
    let mut commitment = build_unsigned_commitment(unsigned);
    let transcript = encode_blob_freshness_commitment_transcript(&commitment)?;
    commitment.signature = signing_key.sign(&transcript)?;
    Ok(commitment)
}

/// Validates and signs an [`UnsignedBlobFreshnessCommitment`] directly from slice `[96..128]`
/// of a packed 128-byte Keystore v3 [`SecretBuffer`] (`DSK_d`), allocating zero extra
/// swap-pinned OS pages and scrubbing the active stack frame.
pub fn sign_blob_freshness_commitment_with_packed_v3(
    unsigned: UnsignedBlobFreshnessCommitment,
    packed_v3_secret: &SecretBuffer,
) -> Result<SignedBlobFreshnessCommitment, CryptoError> {
    let mut commitment = build_unsigned_commitment(unsigned);
    let transcript = encode_blob_freshness_commitment_transcript(&commitment)?;
    commitment.signature = ed25519_sign_with_packed_v3(packed_v3_secret, &transcript)?;
    Ok(commitment)
}

/// Strictly verifies a [`SignedBlobFreshnessCommitment`] against `signer_vk` (`DPK_d`)
/// using RFC 8032 strict verification ([`Ed25519VerifyingKey::verify_strict`]).
pub fn verify_blob_freshness_commitment(
    commitment: &SignedBlobFreshnessCommitment,
    signer_vk: &Ed25519VerifyingKey,
) -> Result<(), CryptoError> {
    let transcript = encode_blob_freshness_commitment_transcript(commitment)?;
    signer_vk.verify_strict(&transcript, &commitment.signature)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::envelope::PACKED_V3_KEYSTORE_PLAINTEXT_LEN;
    use crate::memory::MemoryLockPolicy;
    use crate::signing::{
        ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ML_DSA_65_SIGNATURE_LEN,
        PACKED_V3_ED25519_SEED_OFFSET,
    };

    type SignedMutator = (&'static str, fn(&mut SignedBlobFreshnessCommitment));
    type UnsignedMutator = (&'static str, fn(&mut UnsignedBlobFreshnessCommitment));

    fn sample_unsigned_rev1() -> UnsignedBlobFreshnessCommitment {
        UnsignedBlobFreshnessCommitment {
            workspace_id: "ws_01HZXW9N6M4K7Q8V3B2P5R9T1Y".to_owned(),
            resource_id: "res_doc_alpha_001".to_owned(),
            key_version: 3,
            revision: 1,
            blob_id: "vblob_9f8e7d6c5b4a3210".to_owned(),
            blob_sha256: [0xA5u8; 32],
            prev_blob_sha256: [0u8; 32],
            authority_seq: 7,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 2,
            signer_roster_seq: 4,
            signer_device_id: "dev_laptop_01".to_owned(),
        }
    }

    fn sample_unsigned_rev2() -> UnsignedBlobFreshnessCommitment {
        let mut u = sample_unsigned_rev1();
        u.revision = 2;
        u.blob_id = "vblob_1122334455667788".to_owned();
        u.prev_blob_sha256 = [0xA5u8; 32];
        u.blob_sha256 = [0x5Au8; 32];
        u
    }

    fn fixed_signing_key(seed_byte: u8) -> Ed25519SigningKey {
        let seed_buf =
            SecretBuffer::with_policy([seed_byte; ED25519_SEED_LEN], MemoryLockPolicy::BestEffort)
                .unwrap();
        Ed25519SigningKey::from_secret_buffer(seed_buf).unwrap()
    }

    fn hand_encode_commitment(c: &SignedBlobFreshnessCommitment) -> Vec<u8> {
        let mut expected = Vec::new();
        expected.extend_from_slice(b"veil-v1-blob-commitment\0");
        expected.extend_from_slice(&c.format_version.to_be_bytes());
        expected.push(c.signature_algorithm.wire_id());
        expected.extend_from_slice(&(c.workspace_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(c.workspace_id.as_bytes());
        expected.extend_from_slice(&(c.resource_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(c.resource_id.as_bytes());
        expected.extend_from_slice(&c.key_version.to_be_bytes());
        expected.extend_from_slice(&c.revision.to_be_bytes());
        expected.extend_from_slice(&(c.blob_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(c.blob_id.as_bytes());
        expected.extend_from_slice(&c.blob_sha256);
        expected.extend_from_slice(&c.prev_blob_sha256);
        expected.extend_from_slice(&c.authority_seq.to_be_bytes());
        expected.extend_from_slice(&(c.signer_user_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(c.signer_user_id.as_bytes());
        expected.extend_from_slice(&c.signer_root_generation.to_be_bytes());
        expected.extend_from_slice(&c.signer_roster_seq.to_be_bytes());
        expected.extend_from_slice(&(c.signer_device_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(c.signer_device_id.as_bytes());
        expected
    }

    #[test]
    fn domain_constant_matches_adr_005_verbatim() {
        assert_eq!(BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION, 1);
        assert_eq!(
            BLOB_FRESHNESS_COMMITMENT_DOMAIN,
            b"veil-v1-blob-commitment\0"
        );
        assert_eq!(BLOB_FRESHNESS_COMMITMENT_DOMAIN.len(), 24);
        assert_eq!(BLOB_FRESHNESS_COMMITMENT_DOMAIN[23], 0x00);
    }

    #[test]
    fn golden_transcript_byte_exact_and_round_trip() {
        let sk = fixed_signing_key(0x11);
        let vk = sk.verifying_key().unwrap();

        let signed = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();
        let encoded = encode_blob_freshness_commitment_transcript(&signed).unwrap();
        let expected = hand_encode_commitment(&signed);
        assert_eq!(encoded, expected);

        let decoded =
            decode_blob_freshness_commitment_transcript(&encoded, signed.signature, None).unwrap();
        assert_eq!(decoded, signed);

        verify_blob_freshness_commitment(&signed, &vk).unwrap();
        verify_blob_freshness_commitment(&decoded, &vk).unwrap();
    }

    #[test]
    fn packed_v3_signing_matches_signing_key_bit_for_bit_and_handles_errors() {
        let seed = [0x42u8; ED25519_SEED_LEN];
        let sk = Ed25519SigningKey::from_secret_buffer(
            SecretBuffer::with_policy(seed, MemoryLockPolicy::BestEffort).unwrap(),
        )
        .unwrap();
        let vk = sk.verifying_key().unwrap();

        let mut packed_raw = [0x99u8; PACKED_V3_KEYSTORE_PLAINTEXT_LEN];
        packed_raw[PACKED_V3_ED25519_SEED_OFFSET..PACKED_V3_ED25519_SEED_OFFSET + ED25519_SEED_LEN]
            .copy_from_slice(&seed);
        let mut packed_buf =
            SecretBuffer::with_policy(packed_raw, MemoryLockPolicy::BestEffort).unwrap();

        let signed_direct = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();
        let signed_packed =
            sign_blob_freshness_commitment_with_packed_v3(sample_unsigned_rev2(), &packed_buf)
                .unwrap();
        assert_eq!(signed_direct, signed_packed);
        verify_blob_freshness_commitment(&signed_packed, &vk).unwrap();

        // Purged packed SecretBuffer fails closed with SecretPurged.
        packed_buf.purge();
        assert!(matches!(
            sign_blob_freshness_commitment_with_packed_v3(sample_unsigned_rev2(), &packed_buf),
            Err(CryptoError::SecretPurged)
        ));

        // Purged Ed25519SigningKey fails closed with SecretPurged.
        let mut sk_to_purge = fixed_signing_key(0x43);
        sk_to_purge.purge();
        assert!(matches!(
            sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk_to_purge),
            Err(CryptoError::SecretPurged)
        ));

        // Wrong-length packed SecretBuffer fails closed with InvalidKeyLength.
        let short_buf =
            SecretBuffer::with_policy([0x11u8; 96], MemoryLockPolicy::BestEffort).unwrap();
        assert!(matches!(
            sign_blob_freshness_commitment_with_packed_v3(sample_unsigned_rev2(), &short_buf),
            Err(CryptoError::InvalidKeyLength {
                expected: 128,
                actual: 96
            })
        ));
    }

    #[test]
    fn prev_blob_sha256_rules_revision_1_and_legacy_backfill() {
        let sk = fixed_signing_key(0x21);
        let vk = sk.verifying_key().unwrap();

        // revision == 1 with all-zero prev_blob_sha256: valid create.
        let rev1_ok = sign_blob_freshness_commitment(sample_unsigned_rev1(), &sk).unwrap();
        verify_blob_freshness_commitment(&rev1_ok, &vk).unwrap();

        // revision == 1 with non-zero prev_blob_sha256: rejected in sign, encode, verify, decode.
        let mut rev1_bad = sample_unsigned_rev1();
        rev1_bad.prev_blob_sha256[31] = 0x01;
        assert!(matches!(
            sign_blob_freshness_commitment(rev1_bad, &sk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let mut rev1_mut = rev1_ok.clone();
        rev1_mut.prev_blob_sha256[0] = 0x01;
        assert!(matches!(
            encode_blob_freshness_commitment_transcript(&rev1_mut),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            verify_blob_freshness_commitment(&rev1_mut, &vk),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        let bad_bytes = hand_encode_commitment(&rev1_mut);
        assert!(matches!(
            decode_blob_freshness_commitment_transcript(&bad_bytes, rev1_mut.signature, None),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // revision > 1 with all-zero prev_blob_sha256: MUST BE ALLOWED for pre-ADR-005 backfill.
        for backfill_rev in [2u64, 7u64, 42u64] {
            let mut backfill = sample_unsigned_rev1();
            backfill.revision = backfill_rev;
            backfill.prev_blob_sha256 = [0u8; 32];
            let signed = sign_blob_freshness_commitment(backfill, &sk).unwrap();
            let encoded = encode_blob_freshness_commitment_transcript(&signed).unwrap();
            let decoded =
                decode_blob_freshness_commitment_transcript(&encoded, signed.signature, None)
                    .unwrap();
            assert_eq!(decoded, signed);
            verify_blob_freshness_commitment(&signed, &vk).unwrap();
        }

        // revision > 1 with non-zero prev_blob_sha256: normal update allowed.
        let rev2_ok = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();
        verify_blob_freshness_commitment(&rev2_ok, &vk).unwrap();
    }

    #[test]
    fn single_bit_mutation_on_every_field_breaks_verification() {
        let sk = fixed_signing_key(0x31);
        let vk = sk.verifying_key().unwrap();
        let other_vk = fixed_signing_key(0x32).verifying_key().unwrap();

        let base = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();
        verify_blob_freshness_commitment(&base, &vk).unwrap();

        // Wrong verifying key.
        assert!(matches!(
            verify_blob_freshness_commitment(&base, &other_vk),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Mutate each field one by one.
        let mutations: [SignedMutator; 13] = [
            ("workspace_id", |c| c.workspace_id.push('x')),
            ("resource_id", |c| c.resource_id.push('x')),
            ("key_version", |c| c.key_version ^= 1),
            ("revision", |c| c.revision += 1),
            ("blob_id", |c| c.blob_id.push('x')),
            ("blob_sha256", |c| c.blob_sha256[15] ^= 0x01),
            ("prev_blob_sha256", |c| c.prev_blob_sha256[15] ^= 0x01),
            ("authority_seq", |c| c.authority_seq += 1),
            ("signer_user_id", |c| c.signer_user_id.push('x')),
            ("signer_root_generation", |c| c.signer_root_generation += 1),
            ("signer_roster_seq", |c| c.signer_roster_seq += 1),
            ("signer_device_id", |c| c.signer_device_id.push('x')),
            ("signature", |c| {
                let mut raw = *c.signature.as_bytes();
                raw[0] ^= 0x01;
                c.signature = Ed25519Signature::from_bytes(raw);
            }),
        ];

        for (label, mutate) in mutations {
            let mut mutated = base.clone();
            mutate(&mut mutated);
            let err = verify_blob_freshness_commitment(&mutated, &vk).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidSignature(_)),
                "mutating {label} should yield InvalidSignature, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_malleable_s_ge_l_non_canonical_r_and_weak_public_keys() {
        // Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
        const L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];

        let sk = fixed_signing_key(0x55);
        let vk = sk.verifying_key().unwrap();
        let signed = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();

        // Malleable S' = S + L (mod 2^256).
        let mut malleable = *signed.signature.as_bytes();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(malleable[32 + i]) + u16::from(L_LE[i]) + carry;
            #[allow(clippy::cast_possible_truncation)]
            {
                malleable[32 + i] = (sum & 0xff) as u8;
            }
            carry = sum >> 8;
        }
        let mut malleable_c = signed.clone();
        malleable_c.signature = Ed25519Signature::from_bytes(malleable);
        assert!(matches!(
            verify_blob_freshness_commitment(&malleable_c, &vk),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Non-canonical R (y = 2^255 - 19).
        let mut non_canon_r = *signed.signature.as_bytes();
        non_canon_r[0] = 0xed;
        for b in &mut non_canon_r[1..31] {
            *b = 0xff;
        }
        non_canon_r[31] = 0x7f;
        let mut non_canon_c = signed;
        non_canon_c.signature = Ed25519Signature::from_bytes(non_canon_r);
        let err = verify_blob_freshness_commitment(&non_canon_c, &vk).unwrap_err();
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
        let sk = fixed_signing_key(0x61);
        let vk = sk.verifying_key().unwrap();
        let base = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();
        let valid_bytes = encode_blob_freshness_commitment_transcript(&base).unwrap();

        // sig_alg == 2 (Ed25519MlDsa65) rejected fail-closed in encode, verify, decode.
        let mut pq_alg = base.clone();
        pq_alg.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
        assert!(matches!(
            encode_blob_freshness_commitment_transcript(&pq_alg),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        assert!(matches!(
            verify_blob_freshness_commitment(&pq_alg, &vk),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        // Even if pq_signature is also Some, ensure_phase1_supported runs FIRST -> UnsupportedFormat.
        pq_alg.pq_signature = Some(vec![0u8; ML_DSA_65_SIGNATURE_LEN]);
        assert!(matches!(
            encode_blob_freshness_commitment_transcript(&pq_alg),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        assert!(matches!(
            verify_blob_freshness_commitment(&pq_alg, &vk),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        let mut pq_wire = valid_bytes.clone();
        pq_wire[BLOB_FRESHNESS_COMMITMENT_DOMAIN.len() + 2] = 2;
        assert!(matches!(
            decode_blob_freshness_commitment_transcript(&pq_wire, base.signature, None),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        // Unknown sig_alg wire IDs (0, 3, 255) -> UnsupportedFormat.
        for bad_alg in [0u8, 3u8, 255u8] {
            let mut bad_wire = valid_bytes.clone();
            bad_wire[BLOB_FRESHNESS_COMMITMENT_DOMAIN.len() + 2] = bad_alg;
            assert!(matches!(
                decode_blob_freshness_commitment_transcript(&bad_wire, base.signature, None),
                Err(CryptoError::UnsupportedFormat(_))
            ));
        }

        // Non-null pq_signature with Ed25519 -> EnvelopeValidationFailed in encode, verify, decode.
        for pq_sig in [vec![], vec![0xABu8; ML_DSA_65_SIGNATURE_LEN]] {
            let mut spurious = base.clone();
            spurious.pq_signature = Some(pq_sig.clone());
            assert!(matches!(
                encode_blob_freshness_commitment_transcript(&spurious),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
            assert!(matches!(
                verify_blob_freshness_commitment(&spurious, &vk),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
            assert!(matches!(
                decode_blob_freshness_commitment_transcript(
                    &valid_bytes,
                    base.signature,
                    Some(pq_sig)
                ),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
        }
    }

    #[test]
    fn rejects_zero_fields_empty_ids_bad_format_domain_truncation_trailing_utf8_and_oom() {
        let sk = fixed_signing_key(0x71);
        let vk = sk.verifying_key().unwrap();
        let base = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();
        let valid_bytes = encode_blob_freshness_commitment_transcript(&base).unwrap();

        // Bad format_version -> UnsupportedFormat.
        for bad_ver in [0u16, 2u16, u16::MAX] {
            let mut c = base.clone();
            c.format_version = bad_ver;
            assert!(matches!(
                encode_blob_freshness_commitment_transcript(&c),
                Err(CryptoError::UnsupportedFormat(_))
            ));
            assert!(matches!(
                verify_blob_freshness_commitment(&c, &vk),
                Err(CryptoError::UnsupportedFormat(_))
            ));
            let mut raw = valid_bytes.clone();
            let ver_offset = BLOB_FRESHNESS_COMMITMENT_DOMAIN.len();
            raw[ver_offset..ver_offset + 2].copy_from_slice(&bad_ver.to_be_bytes());
            assert!(matches!(
                decode_blob_freshness_commitment_transcript(&raw, base.signature, None),
                Err(CryptoError::UnsupportedFormat(_))
            ));
        }

        // Bad domain -> MalformedStream.
        let mut bad_domain = valid_bytes.clone();
        bad_domain[0] ^= 0x01;
        assert!(matches!(
            decode_blob_freshness_commitment_transcript(&bad_domain, base.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));
        let mut missing_nul = valid_bytes.clone();
        missing_nul[23] = b'!';
        assert!(matches!(
            decode_blob_freshness_commitment_transcript(&missing_nul, base.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));

        // Truncated at EVERY byte boundary -> TruncatedStream.
        for cut in 0..valid_bytes.len() {
            assert!(
                matches!(
                    decode_blob_freshness_commitment_transcript(
                        &valid_bytes[..cut],
                        base.signature,
                        None
                    ),
                    Err(CryptoError::TruncatedStream)
                ),
                "truncation at {cut} must fail with TruncatedStream"
            );
        }

        // Trailing bytes -> MalformedStream.
        let mut trailing = valid_bytes.clone();
        trailing.push(0x00);
        assert!(matches!(
            decode_blob_freshness_commitment_transcript(&trailing, base.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));

        // Crafted u64::MAX length prefix -> TruncatedStream (zero OOM).
        let mut oom_attempt = Vec::new();
        oom_attempt.extend_from_slice(BLOB_FRESHNESS_COMMITMENT_DOMAIN);
        oom_attempt.extend_from_slice(&1u16.to_be_bytes());
        oom_attempt.push(1u8);
        oom_attempt.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(
            decode_blob_freshness_commitment_transcript(&oom_attempt, base.signature, None),
            Err(CryptoError::TruncatedStream)
        ));

        // Invalid UTF-8 in workspace_id -> MalformedStream.
        let mut bad_utf8 = valid_bytes.clone();
        let ws_bytes_start = BLOB_FRESHNESS_COMMITMENT_DOMAIN.len() + 2 + 1 + 8;
        bad_utf8[ws_bytes_start] = 0xFF;
        bad_utf8[ws_bytes_start + 1] = 0xFE;
        assert!(matches!(
            decode_blob_freshness_commitment_transcript(&bad_utf8, base.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));

        // Zero numeric fields and empty string IDs -> EnvelopeValidationFailed in sign, encode, verify, decode.
        let invalid_cases: [UnsignedMutator; 10] = [
            ("empty workspace_id", |u| u.workspace_id.clear()),
            ("empty resource_id", |u| u.resource_id.clear()),
            ("zero key_version", |u| u.key_version = 0),
            ("zero revision", |u| u.revision = 0),
            ("empty blob_id", |u| u.blob_id.clear()),
            ("zero authority_seq", |u| u.authority_seq = 0),
            ("empty signer_user_id", |u| u.signer_user_id.clear()),
            ("zero signer_root_generation", |u| {
                u.signer_root_generation = 0;
            }),
            ("zero signer_roster_seq", |u| u.signer_roster_seq = 0),
            ("empty signer_device_id", |u| u.signer_device_id.clear()),
        ];

        for (label, corrupt) in invalid_cases {
            let mut u = sample_unsigned_rev2();
            corrupt(&mut u);
            assert!(
                matches!(
                    sign_blob_freshness_commitment(u.clone(), &sk),
                    Err(CryptoError::EnvelopeValidationFailed(_))
                ),
                "sign should fail for {label}"
            );
            let mut bad_signed = build_unsigned_commitment(u);
            bad_signed.signature = base.signature;
            assert!(
                matches!(
                    encode_blob_freshness_commitment_transcript(&bad_signed),
                    Err(CryptoError::EnvelopeValidationFailed(_))
                ),
                "encode should fail for {label}"
            );
            assert!(
                matches!(
                    verify_blob_freshness_commitment(&bad_signed, &vk),
                    Err(CryptoError::EnvelopeValidationFailed(_))
                ),
                "verify should fail for {label}"
            );
            let raw = hand_encode_commitment(&bad_signed);
            assert!(
                matches!(
                    decode_blob_freshness_commitment_transcript(&raw, bad_signed.signature, None),
                    Err(CryptoError::EnvelopeValidationFailed(_))
                ),
                "decode should fail for {label}"
            );
        }
    }

    #[test]
    fn serde_json_round_trip_omits_none_pq_signature() {
        let sk = fixed_signing_key(0x81);
        let signed = sign_blob_freshness_commitment(sample_unsigned_rev2(), &sk).unwrap();
        let json = serde_json::to_string(&signed).unwrap();
        assert!(
            !json.contains("pq_signature"),
            "None pq_signature must be omitted from JSON: {json}"
        );
        let restored: SignedBlobFreshnessCommitment = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, signed);
    }
}
