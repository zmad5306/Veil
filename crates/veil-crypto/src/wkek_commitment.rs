//! Canonical binary transcript codec, `recipient_devices_hash`, `HKDF-SHA256` key confirmation,
//! and strict Ed25519 verifier for ADR-005 §3.2.2 `WkekEpochCommitment`.
//!
//! # Security Properties
//! - Deterministic big-endian binary transcript with `u64 BE` length prefixes.
//! - `wkek_key_commitment` is computed strictly inside [`SecretBuffer::with_lock`] using
//!   `crate::envelope::hkdf_sha256_into`, zeroizing the intermediate PRK, scrubbing the active
//!   stack frame, and allocating **0 extra swap-pinned OS pages**.
//! - All commitment and chain hash comparisons use [`subtle::ConstantTimeEq`].
//! - All Ed25519 verifications use [`Ed25519VerifyingKey::verify_strict`].

use core::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::aead::{CipherSuite, KEY_LEN};
use crate::envelope::{
    X25519_PUBLIC_KEY_LEN, append_len_prefixed, hkdf_sha256_into,
    validate_x25519_public_key_contributory,
};
use crate::error::CryptoError;
use crate::memory::SecretBuffer;
use crate::roster::BinaryCursor;
use crate::signing::{
    Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, RosterKemAlgorithm, SigningAlgorithm,
    ed25519_sign_with_packed_v3, validate_kem_mlkem_key,
};

/// Canonical transcript format version for [`WkekEpochCommitment`] (ADR-005 §3.2.2).
pub const WKEK_EPOCH_COMMITMENT_FORMAT_VERSION: u16 = 1;

/// Verbatim domain separator for `recipient_devices_hash` (ADR-005 §2.3, §3.2.2).
pub const WKEK_RECIPIENT_ROSTER_DOMAIN: &[u8] = b"veil-v1-wkek-recipient-roster\0";

/// Verbatim HKDF-SHA256 salt for `wkek_key_commitment` (ADR-005 §2.3, §3.2.2 — NO trailing NUL).
pub const WKEK_KEY_COMMITMENT_SALT: &[u8] = b"veil-v1-wkek-commitment-salt";

/// Verbatim HKDF-SHA256 info prefix for `wkek_key_commitment` (ADR-005 §2.3, §3.2.2).
pub const WKEK_KEY_COMMITMENT_INFO_PREFIX: &[u8] = b"veil-v1-wkek-commitment-info\0";

/// Verbatim domain separator for [`WkekEpochCommitment`] signing transcripts (ADR-005 §2.3, §3.2.2).
pub const WKEK_EPOCH_COMMITMENT_DOMAIN: &[u8] = b"veil-v1-wkek-epoch-commitment\0";

/// Verbatim domain separator for [`WkekEpochCommitment`] `commitment_hash` chain links (ADR-005 §2.3, §3.2.2).
pub const WKEK_EPOCH_COMMITMENT_HASH_DOMAIN: &[u8] = b"veil-v1-wkek-epoch-commitment-hash\0";

/// Wrap posture committed for a workspace `WKEK` epoch (ADR-005 §3.2.2, §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum WkekWrapPosture {
    /// Epoch contains at least one legacy classical X25519 recipient device (`1`).
    MixedClassical = 1,
    /// Every active recipient device uses Post-Quantum Hybrid `X25519 + ML-KEM-768` (`2`).
    StrictPqHybrid = 2,
}

impl WkekWrapPosture {
    /// Returns the canonical wire-format posture identifier (`1` or `2`).
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Returns the canonical lowercase ASCII posture label (`"mixed_classical"` or `"strict_pq_hybrid"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MixedClassical => "mixed_classical",
            Self::StrictPqHybrid => "strict_pq_hybrid",
        }
    }

    /// Parses a [`WkekWrapPosture`] from its canonical wire identifier (`1` or `2`).
    pub fn from_wire_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MixedClassical),
            2 => Ok(Self::StrictPqHybrid),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported WKEK wrap posture wire id {other}"
            ))),
        }
    }

    /// Parses a [`WkekWrapPosture`] from its canonical lowercase ASCII label.
    pub fn from_str_name(name: &str) -> Result<Self, CryptoError> {
        match name {
            "mixed_classical" => Ok(Self::MixedClassical),
            "strict_pq_hybrid" => Ok(Self::StrictPqHybrid),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported WKEK wrap posture `{other}`"
            ))),
        }
    }

    /// Returns `true` iff this epoch commits to strict Post-Quantum Hybrid wrapping.
    #[must_use]
    pub const fn is_strict_pq_hybrid(self) -> bool {
        matches!(self, Self::StrictPqHybrid)
    }
}

impl fmt::Display for WkekWrapPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Active recipient device entry hashed into [`WkekEpochCommitment::recipient_devices_hash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WkekRecipientDevice {
    /// Account user identifier owning this device (non-empty UTF-8).
    pub user_id: String,
    /// Opaque device identifier (non-empty UTF-8).
    pub device_id: String,
    /// Device KEM algorithm (`X25519` or `X25519MlKem768`).
    pub kem_algorithm: RosterKemAlgorithm,
    /// Raw 32-byte X25519 public key.
    pub public_key_x25519: [u8; X25519_PUBLIC_KEY_LEN],
    /// Empty (`0B`) iff `X25519`; exact `1,184B` canonical FIPS 203 ML-KEM-768 key iff `X25519MlKem768`.
    pub public_key_mlkem768: Vec<u8>,
    /// Validated canonical non-weak 32-byte Ed25519 device verifying key (`DPK_d`).
    pub device_signing_pk: Ed25519VerifyingKey,
}

/// Unsigned input builder for [`sign_wkek_epoch_commitment`] and
/// [`sign_wkek_epoch_commitment_with_packed_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedWkekEpochCommitment {
    /// Opaque workspace identifier (non-empty UTF-8).
    pub workspace_id: String,
    /// Monotonic workspace key version (`>= 1`).
    pub wk_version: u32,
    /// All-zero `[0u8; 32]` iff genesis commitment (`wk_version == genesis_wk_version`);
    /// otherwise `commitment_hash` of `wk_version - 1`.
    pub prev_commitment_hash: [u8; 32],
    /// Verified `WorkspaceAuthorityStatement` sequence number (`>= 1`) under which this epoch was minted.
    pub authority_seq: u64,
    /// `authority_statement_hash` of `WorkspaceAuthorityStatement[authority_seq]`.
    pub authority_statement_hash: [u8; 32],
    /// Committed KEM wrap posture (`MixedClassical` or `StrictPqHybrid`).
    pub wrap_posture: WkekWrapPosture,
    /// AEAD cipher suite used for workspace payloads/manifests in this epoch.
    pub payload_cipher_suite: CipherSuite,
    /// SHA-256 digest of the sorted active recipient device set (`compute_recipient_devices_hash`).
    pub recipient_devices_hash: [u8; 32],
    /// HKDF-SHA256 key confirmation over the raw 32-byte `WKEK` (`compute_wkek_key_commitment`).
    pub wkek_key_commitment: [u8; 32],
    /// UTC Unix seconds when this commitment was issued.
    pub issued_at: i64,
    /// User identifier of the signing `Owner` or `Admin`.
    pub signer_user_id: String,
    /// Signer's account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// `0` iff `signer_device_id` is `None` (signed directly by `RSK_signer`);
    /// `>= 1` iff `signer_device_id` is `Some(...)` (signed by `DSK_signer`).
    pub signer_roster_seq: u64,
    /// `None` iff `signer_roster_seq == 0`; `Some(non_empty)` iff `signer_roster_seq >= 1`.
    pub signer_device_id: Option<String>,
}

/// Signed immutable workspace `WKEK` epoch commitment (ADR-005 §3.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WkekEpochCommitment {
    /// Canonical transcript format version (MUST be `1`).
    pub format_version: u16,
    /// Signing algorithm (`Ed25519` in Phase 1; reserved `Ed25519MlDsa65` for Phase 2).
    pub signature_algorithm: SigningAlgorithm,
    /// Opaque workspace identifier (non-empty UTF-8).
    pub workspace_id: String,
    /// Monotonic workspace key version (`>= 1`).
    pub wk_version: u32,
    /// All-zero `[0u8; 32]` iff genesis commitment (`wk_version == genesis_wk_version`);
    /// otherwise `commitment_hash` of `wk_version - 1`.
    pub prev_commitment_hash: [u8; 32],
    /// Verified `WorkspaceAuthorityStatement` sequence number (`>= 1`).
    pub authority_seq: u64,
    /// `authority_statement_hash` of `WorkspaceAuthorityStatement[authority_seq]`.
    pub authority_statement_hash: [u8; 32],
    /// Committed KEM wrap posture (`MixedClassical` or `StrictPqHybrid`).
    pub wrap_posture: WkekWrapPosture,
    /// AEAD cipher suite used for workspace payloads/manifests in this epoch.
    pub payload_cipher_suite: CipherSuite,
    /// SHA-256 digest of the sorted active recipient device set.
    pub recipient_devices_hash: [u8; 32],
    /// HKDF-SHA256 key confirmation over the raw 32-byte `WKEK`.
    pub wkek_key_commitment: [u8; 32],
    /// UTC Unix seconds when this commitment was issued.
    pub issued_at: i64,
    /// User identifier of the signing `Owner` or `Admin`.
    pub signer_user_id: String,
    /// Signer's account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// `0` iff `signer_device_id` is `None` (signed directly by `RSK_signer`);
    /// `>= 1` iff `signer_device_id` is `Some(...)` (signed by `DSK_signer`).
    pub signer_roster_seq: u64,
    /// `None` iff `signer_roster_seq == 0`; `Some(non_empty)` iff `signer_roster_seq >= 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_device_id: Option<String>,
    /// RFC 8032 Ed25519 signature over the canonical binary transcript.
    pub signature: Ed25519Signature,
    /// Reserved Phase 2 ML-DSA-65 signature (`None` iff `Ed25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<Vec<u8>>,
}

impl WkekEpochCommitment {
    /// Computes this commitment's canonical `commitment_hash`.
    pub fn commitment_hash(&self) -> Result<[u8; 32], CryptoError> {
        hash_wkek_epoch_commitment(self)
    }

    /// Recomputes `wkek_key_commitment` inside `wkek.with_lock(...)` and verifies constant-time
    /// equality against `self.wkek_key_commitment`.
    pub fn verify_wkek_key_commitment(&self, wkek: &SecretBuffer) -> Result<(), CryptoError> {
        verify_wkek_key_commitment(
            wkek,
            &self.workspace_id,
            self.wk_version,
            &self.prev_commitment_hash,
            self.authority_seq,
            &self.authority_statement_hash,
            self.wrap_posture,
            self.payload_cipher_suite,
            &self.recipient_devices_hash,
            &self.wkek_key_commitment,
        )
    }
}

/// Validates that every device in `devices` conforms to `wrap_posture` (when `StrictPqHybrid`,
/// every recipient device MUST advertise `X25519MlKem768`).
pub fn validate_recipient_devices_for_posture(
    wrap_posture: WkekWrapPosture,
    devices: &[WkekRecipientDevice],
) -> Result<(), CryptoError> {
    if wrap_posture.is_strict_pq_hybrid() {
        for dev in devices {
            if !dev.kem_algorithm.is_post_quantum_hybrid() {
                return Err(CryptoError::EnvelopeValidationFailed(format!(
                    "strict_pq_hybrid epoch rejects classical X25519 recipient device `{}`/`{}`",
                    dev.user_id, dev.device_id
                )));
            }
        }
    }
    Ok(())
}

/// Computes `recipient_devices_hash` over `devices` (ADR-005 §3.2.2).
///
/// Fails closed if `devices` is empty, contains empty IDs, is not strictly sorted ascending
/// by UTF-8 `(user_id, device_id)` bytes, contains duplicates, or carries invalid KEM / Ed25519 keys.
pub fn compute_recipient_devices_hash(
    devices: &[WkekRecipientDevice],
) -> Result<[u8; 32], CryptoError> {
    if devices.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "recipient_devices_hash requires at least one active recipient device".to_owned(),
        ));
    }
    let device_count = u32::try_from(devices.len()).map_err(|_| {
        CryptoError::EnvelopeValidationFailed("recipient device count exceeds u32::MAX".to_owned())
    })?;

    let mut hasher = Sha256::new();
    hasher.update(WKEK_RECIPIENT_ROSTER_DOMAIN);
    hasher.update(device_count.to_be_bytes());

    let mut prev_key: Option<(&[u8], &[u8])> = None;
    let mut len_buf = Vec::with_capacity(64);
    for dev in devices {
        if dev.user_id.is_empty() {
            return Err(CryptoError::EnvelopeValidationFailed(
                "recipient device user_id must not be empty".to_owned(),
            ));
        }
        if dev.device_id.is_empty() {
            return Err(CryptoError::EnvelopeValidationFailed(
                "recipient device device_id must not be empty".to_owned(),
            ));
        }
        let key = (dev.user_id.as_bytes(), dev.device_id.as_bytes());
        if let Some(prev) = prev_key
            && key <= prev
        {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "recipient devices must be strictly sorted ascending by UTF-8 (user_id, device_id) with no duplicates (offending `{}`/`{}`)",
                dev.user_id, dev.device_id
            )));
        }
        prev_key = Some(key);

        validate_x25519_public_key_contributory(&dev.public_key_x25519)?;
        validate_kem_mlkem_key(dev.kem_algorithm, &dev.public_key_mlkem768)?;
        let _ = Ed25519VerifyingKey::try_from_bytes(*dev.device_signing_pk.as_bytes())?;

        len_buf.clear();
        append_len_prefixed(&mut len_buf, dev.user_id.as_bytes());
        append_len_prefixed(&mut len_buf, dev.device_id.as_bytes());
        len_buf.push(dev.kem_algorithm.wire_id());
        len_buf.extend_from_slice(&dev.public_key_x25519);
        append_len_prefixed(&mut len_buf, &dev.public_key_mlkem768);
        len_buf.extend_from_slice(dev.device_signing_pk.as_bytes());
        hasher.update(&len_buf);
    }

    Ok(hasher.finalize().into())
}

/// Computes `wkek_key_commitment` via `HKDF-SHA256` directly inside `wkek.with_lock(...)`
/// (ADR-005 §3.2.2), allocating zero extra swap-pinned OS pages and scrubbing stack frames.
#[allow(clippy::too_many_arguments)]
pub fn compute_wkek_key_commitment(
    wkek: &SecretBuffer,
    workspace_id: &str,
    wk_version: u32,
    prev_commitment_hash: &[u8; 32],
    authority_seq: u64,
    authority_statement_hash: &[u8; 32],
    wrap_posture: WkekWrapPosture,
    payload_cipher_suite: CipherSuite,
    recipient_devices_hash: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    if workspace_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "wkek_key_commitment workspace_id must not be empty".to_owned(),
        ));
    }
    if wk_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "wkek_key_commitment wk_version must be >= 1".to_owned(),
        ));
    }
    if authority_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "wkek_key_commitment authority_seq must be >= 1".to_owned(),
        ));
    }

    let mut info = Vec::with_capacity(
        WKEK_KEY_COMMITMENT_INFO_PREFIX.len() + 8 + workspace_id.len() + 4 + 32 + 8 + 32 + 2 + 32,
    );
    info.extend_from_slice(WKEK_KEY_COMMITMENT_INFO_PREFIX);
    append_len_prefixed(&mut info, workspace_id.as_bytes());
    info.extend_from_slice(&wk_version.to_be_bytes());
    info.extend_from_slice(prev_commitment_hash);
    info.extend_from_slice(&authority_seq.to_be_bytes());
    info.extend_from_slice(authority_statement_hash);
    info.push(wrap_posture.wire_id());
    info.push(payload_cipher_suite.id());
    info.extend_from_slice(recipient_devices_hash);

    wkek.with_lock(|ikm| {
        if ikm.len() != KEY_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: KEY_LEN,
                actual: ikm.len(),
            });
        }
        let mut out = [0u8; 32];
        hkdf_sha256_into(ikm, Some(WKEK_KEY_COMMITMENT_SALT), &info, &mut out)?;
        Ok(out)
    })
}

/// Recomputes `wkek_key_commitment` inside `wkek.with_lock(...)` and verifies constant-time
/// equality (`subtle::ConstantTimeEq`) against `expected`.
#[allow(clippy::too_many_arguments)]
pub fn verify_wkek_key_commitment(
    wkek: &SecretBuffer,
    workspace_id: &str,
    wk_version: u32,
    prev_commitment_hash: &[u8; 32],
    authority_seq: u64,
    authority_statement_hash: &[u8; 32],
    wrap_posture: WkekWrapPosture,
    payload_cipher_suite: CipherSuite,
    recipient_devices_hash: &[u8; 32],
    expected: &[u8; 32],
) -> Result<(), CryptoError> {
    let actual = compute_wkek_key_commitment(
        wkek,
        workspace_id,
        wk_version,
        prev_commitment_hash,
        authority_seq,
        authority_statement_hash,
        wrap_posture,
        payload_cipher_suite,
        recipient_devices_hash,
    )?;
    if !bool::from(actual.ct_eq(expected)) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "wkek_key_commitment constant-time verification failed".to_owned(),
        ));
    }
    Ok(())
}

fn validate_signer_device_pairing(
    signer_roster_seq: u64,
    signer_device_id: Option<&str>,
) -> Result<&str, CryptoError> {
    match (signer_roster_seq, signer_device_id) {
        (0, None) => Ok(""),
        (0, Some(_)) => Err(CryptoError::EnvelopeValidationFailed(
            "signer_device_id must be None when signer_roster_seq == 0".to_owned(),
        )),
        (_, None) => Err(CryptoError::EnvelopeValidationFailed(
            "signer_device_id must be Some(non-empty) when signer_roster_seq >= 1".to_owned(),
        )),
        (_, Some("")) => Err(CryptoError::EnvelopeValidationFailed(
            "signer_device_id must not be empty when signer_roster_seq >= 1".to_owned(),
        )),
        (_, Some(dev_id)) => Ok(dev_id),
    }
}

/// Validates and encodes a [`WkekEpochCommitment`] into its canonical ADR-005 §3.2.2
/// big-endian binary signing transcript.
pub fn encode_wkek_epoch_commitment_transcript(
    commitment: &WkekEpochCommitment,
) -> Result<Vec<u8>, CryptoError> {
    if commitment.format_version != WKEK_EPOCH_COMMITMENT_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported WKEK epoch commitment format_version {} (expected {WKEK_EPOCH_COMMITMENT_FORMAT_VERSION})",
            commitment.format_version
        )));
    }
    commitment.signature_algorithm.ensure_phase1_supported()?;
    if commitment.workspace_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment workspace_id must not be empty".to_owned(),
        ));
    }
    if commitment.wk_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment wk_version must be >= 1".to_owned(),
        ));
    }
    if commitment.authority_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment authority_seq must be >= 1".to_owned(),
        ));
    }
    if commitment.signer_user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment signer_user_id must not be empty".to_owned(),
        ));
    }
    if commitment.signer_root_generation == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment signer_root_generation must be >= 1".to_owned(),
        ));
    }
    let signer_device_str = validate_signer_device_pairing(
        commitment.signer_roster_seq,
        commitment.signer_device_id.as_deref(),
    )?;

    let mut out = Vec::with_capacity(
        WKEK_EPOCH_COMMITMENT_DOMAIN.len()
            + 2
            + 1
            + 8
            + commitment.workspace_id.len()
            + 4
            + 32
            + 8
            + 32
            + 2
            + 32
            + 32
            + 8
            + 8
            + commitment.signer_user_id.len()
            + 16
            + 8
            + signer_device_str.len(),
    );
    out.extend_from_slice(WKEK_EPOCH_COMMITMENT_DOMAIN);
    out.extend_from_slice(&commitment.format_version.to_be_bytes());
    out.push(commitment.signature_algorithm.wire_id());
    append_len_prefixed(&mut out, commitment.workspace_id.as_bytes());
    out.extend_from_slice(&commitment.wk_version.to_be_bytes());
    out.extend_from_slice(&commitment.prev_commitment_hash);
    out.extend_from_slice(&commitment.authority_seq.to_be_bytes());
    out.extend_from_slice(&commitment.authority_statement_hash);
    out.push(commitment.wrap_posture.wire_id());
    out.push(commitment.payload_cipher_suite.id());
    out.extend_from_slice(&commitment.recipient_devices_hash);
    out.extend_from_slice(&commitment.wkek_key_commitment);
    out.extend_from_slice(&commitment.issued_at.to_be_bytes());
    append_len_prefixed(&mut out, commitment.signer_user_id.as_bytes());
    out.extend_from_slice(&commitment.signer_root_generation.to_be_bytes());
    out.extend_from_slice(&commitment.signer_roster_seq.to_be_bytes());
    append_len_prefixed(&mut out, signer_device_str.as_bytes());

    Ok(out)
}

/// Decodes a canonical ADR-005 §3.2.2 binary transcript back into a [`WkekEpochCommitment`].
pub fn decode_wkek_epoch_commitment_transcript(
    canonical_payload: &[u8],
    signature: Ed25519Signature,
    pq_signature: Option<Vec<u8>>,
) -> Result<WkekEpochCommitment, CryptoError> {
    let mut cursor = BinaryCursor::new(canonical_payload);
    let domain = cursor.read_exact(WKEK_EPOCH_COMMITMENT_DOMAIN.len())?;
    if domain != WKEK_EPOCH_COMMITMENT_DOMAIN {
        return Err(CryptoError::MalformedStream(
            "WKEK epoch commitment transcript domain separator mismatch".to_owned(),
        ));
    }

    let format_version = cursor.read_u16_be()?;
    if format_version != WKEK_EPOCH_COMMITMENT_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported WKEK epoch commitment format_version {format_version} (expected {WKEK_EPOCH_COMMITMENT_FORMAT_VERSION})"
        )));
    }

    let signature_algorithm = SigningAlgorithm::from_wire_id(cursor.read_u8()?)?;
    signature_algorithm.ensure_phase1_supported()?;
    if pq_signature.is_some() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "pq_signature must be None when signature_algorithm is ed25519".to_owned(),
        ));
    }

    let workspace_id = cursor.read_len_prefixed_utf8("workspace_id")?;
    if workspace_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment workspace_id must not be empty".to_owned(),
        ));
    }

    let wk_version = cursor.read_u32_be()?;
    if wk_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment wk_version must be >= 1".to_owned(),
        ));
    }

    let prev_commitment_hash = cursor.read_array::<32>()?;
    let authority_seq = cursor.read_u64_be()?;
    if authority_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment authority_seq must be >= 1".to_owned(),
        ));
    }
    let authority_statement_hash = cursor.read_array::<32>()?;
    let wrap_posture = WkekWrapPosture::from_wire_id(cursor.read_u8()?)?;
    let cipher_id = cursor.read_u8()?;
    let payload_cipher_suite = CipherSuite::from_id(cipher_id).ok_or_else(|| {
        CryptoError::UnsupportedFormat(format!(
            "unsupported payload_cipher_suite wire id {cipher_id}"
        ))
    })?;
    let recipient_devices_hash = cursor.read_array::<32>()?;
    let wkek_key_commitment = cursor.read_array::<32>()?;
    let issued_at = cursor.read_i64_be()?;
    let signer_user_id = cursor.read_len_prefixed_utf8("signer_user_id")?;
    if signer_user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment signer_user_id must not be empty".to_owned(),
        ));
    }
    let signer_root_generation = cursor.read_u64_be()?;
    if signer_root_generation == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "WKEK epoch commitment signer_root_generation must be >= 1".to_owned(),
        ));
    }
    let signer_roster_seq = cursor.read_u64_be()?;
    let raw_signer_device_id = cursor.read_len_prefixed_utf8("signer_device_id")?;
    let signer_device_id = if raw_signer_device_id.is_empty() {
        None
    } else {
        Some(raw_signer_device_id)
    };
    let _ = validate_signer_device_pairing(signer_roster_seq, signer_device_id.as_deref())?;
    cursor.ensure_eof()?;

    Ok(WkekEpochCommitment {
        format_version,
        signature_algorithm,
        workspace_id,
        wk_version,
        prev_commitment_hash,
        authority_seq,
        authority_statement_hash,
        wrap_posture,
        payload_cipher_suite,
        recipient_devices_hash,
        wkek_key_commitment,
        issued_at,
        signer_user_id,
        signer_root_generation,
        signer_roster_seq,
        signer_device_id,
        signature,
        pq_signature,
    })
}

/// Computes `SHA-256(b"veil-v1-wkek-epoch-commitment-hash\0" || canonical_transcript)`.
#[must_use]
pub fn hash_wkek_epoch_commitment_transcript_bytes(canonical_transcript: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(WKEK_EPOCH_COMMITMENT_HASH_DOMAIN);
    hasher.update(canonical_transcript);
    hasher.finalize().into()
}

/// Encodes `commitment` and computes its canonical `commitment_hash`.
pub fn hash_wkek_epoch_commitment(
    commitment: &WkekEpochCommitment,
) -> Result<[u8; 32], CryptoError> {
    let transcript = encode_wkek_epoch_commitment_transcript(commitment)?;
    Ok(hash_wkek_epoch_commitment_transcript_bytes(&transcript))
}

fn build_unsigned_commitment(unsigned: UnsignedWkekEpochCommitment) -> WkekEpochCommitment {
    WkekEpochCommitment {
        format_version: WKEK_EPOCH_COMMITMENT_FORMAT_VERSION,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: unsigned.workspace_id,
        wk_version: unsigned.wk_version,
        prev_commitment_hash: unsigned.prev_commitment_hash,
        authority_seq: unsigned.authority_seq,
        authority_statement_hash: unsigned.authority_statement_hash,
        wrap_posture: unsigned.wrap_posture,
        payload_cipher_suite: unsigned.payload_cipher_suite,
        recipient_devices_hash: unsigned.recipient_devices_hash,
        wkek_key_commitment: unsigned.wkek_key_commitment,
        issued_at: unsigned.issued_at,
        signer_user_id: unsigned.signer_user_id,
        signer_root_generation: unsigned.signer_root_generation,
        signer_roster_seq: unsigned.signer_roster_seq,
        signer_device_id: unsigned.signer_device_id,
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    }
}

/// Validates and signs an [`UnsignedWkekEpochCommitment`] with an [`Ed25519SigningKey`]
/// (either `RSK_signer` with `signer_roster_seq == 0` or `DSK_signer` with `signer_roster_seq >= 1`).
pub fn sign_wkek_epoch_commitment(
    unsigned: UnsignedWkekEpochCommitment,
    signing_key: &Ed25519SigningKey,
) -> Result<WkekEpochCommitment, CryptoError> {
    let mut commitment = build_unsigned_commitment(unsigned);
    let transcript = encode_wkek_epoch_commitment_transcript(&commitment)?;
    commitment.signature = signing_key.sign(&transcript)?;
    Ok(commitment)
}

/// Validates and signs an [`UnsignedWkekEpochCommitment`] directly using slice `[96..128]`
/// of a packed 128-byte Keystore v3 [`SecretBuffer`] (`DSK_signer`), allocating zero extra
/// swap-pinned OS pages.
pub fn sign_wkek_epoch_commitment_with_packed_v3(
    unsigned: UnsignedWkekEpochCommitment,
    packed_v3_secret: &SecretBuffer,
) -> Result<WkekEpochCommitment, CryptoError> {
    if unsigned.signer_roster_seq == 0 || unsigned.signer_device_id.is_none() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device-signed WKEK epoch commitment (packed v3 DSK) requires signer_roster_seq >= 1 and signer_device_id = Some(...)".to_owned(),
        ));
    }
    let mut commitment = build_unsigned_commitment(unsigned);
    let transcript = encode_wkek_epoch_commitment_transcript(&commitment)?;
    commitment.signature = ed25519_sign_with_packed_v3(packed_v3_secret, &transcript)?;
    Ok(commitment)
}

/// Strictly verifies a single [`WkekEpochCommitment`] against `signer_vk` and returns its
/// canonical `commitment_hash`.
pub fn verify_wkek_epoch_commitment(
    commitment: &WkekEpochCommitment,
    signer_vk: &Ed25519VerifyingKey,
) -> Result<[u8; 32], CryptoError> {
    commitment.signature_algorithm.ensure_phase1_supported()?;
    if commitment.pq_signature.is_some() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "pq_signature must be None when signature_algorithm is ed25519".to_owned(),
        ));
    }
    let transcript = encode_wkek_epoch_commitment_transcript(commitment)?;
    signer_vk.verify_strict(&transcript, &commitment.signature)?;
    Ok(hash_wkek_epoch_commitment_transcript_bytes(&transcript))
}

/// Verifies a genesis or consecutive [`WkekEpochCommitment`] transition against an optional
/// previous `(prev_wk_version, prev_commitment_hash, prev_authority_seq)` pin tuple
/// (ADR-005 §3.2.2, §3.2.3) and returns `next`'s verified `commitment_hash`.
pub fn verify_wkek_epoch_commitment_against_prev_pin(
    genesis_wk_version: u32,
    prev_pin: Option<(u32, [u8; 32], u64)>,
    next: &WkekEpochCommitment,
    next_signer_vk: &Ed25519VerifyingKey,
) -> Result<[u8; 32], CryptoError> {
    if genesis_wk_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "genesis_wk_version must be >= 1".to_owned(),
        ));
    }

    let next_hash = verify_wkek_epoch_commitment(next, next_signer_vk)?;
    let next_prev_is_zero = bool::from(next.prev_commitment_hash.ct_eq(&[0u8; 32]));

    match prev_pin {
        None => {
            if next.wk_version != genesis_wk_version {
                return Err(CryptoError::SequenceMismatch {
                    expected: u64::from(genesis_wk_version),
                    actual: u64::from(next.wk_version),
                });
            }
            if !next_prev_is_zero {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "genesis WKEK epoch commitment must have all-zero prev_commitment_hash"
                        .to_owned(),
                ));
            }
        }
        Some((prev_wk_version, prev_hash, prev_authority_seq)) => {
            if prev_wk_version < genesis_wk_version {
                return Err(CryptoError::EnvelopeValidationFailed(format!(
                    "previous wk_version {prev_wk_version} cannot precede genesis_wk_version {genesis_wk_version}"
                )));
            }
            if prev_authority_seq == 0 {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "previous WKEK epoch commitment authority_seq must be >= 1".to_owned(),
                ));
            }
            let expected_wk = prev_wk_version
                .checked_add(1)
                .ok_or(CryptoError::SequenceOverflow)?;
            if next.wk_version != expected_wk {
                return Err(CryptoError::SequenceMismatch {
                    expected: u64::from(expected_wk),
                    actual: u64::from(next.wk_version),
                });
            }
            if next_prev_is_zero {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "subsequent WKEK epoch commitment must not reset prev_commitment_hash to zero"
                        .to_owned(),
                ));
            }
            if !bool::from(next.prev_commitment_hash.ct_eq(&prev_hash)) {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "WKEK epoch commitment prev_commitment_hash does not match previous commitment_hash"
                        .to_owned(),
                ));
            }
            if next.authority_seq < prev_authority_seq {
                return Err(CryptoError::EnvelopeValidationFailed(format!(
                    "WKEK epoch commitment authority_seq regressed from {prev_authority_seq} to {}",
                    next.authority_seq
                )));
            }
        }
    }

    Ok(next_hash)
}

/// Verifies a genesis (`prev == None`) or consecutive (`prev == Some(p)`)
/// [`WkekEpochCommitment`] transition (ADR-005 §3.2.2) and returns `next`'s verified
/// `commitment_hash`.
///
/// # Preconditions
/// When `prev` is `Some(p)`, the caller MUST have already cryptographically verified `p`'s
/// signature (and signer authorization) against the workspace's verified authority/roster state
/// (or loaded `p` from a trusted store). This function validates `p`'s structural genesis/chain
/// hash invariant (`prev_commitment_hash == [0; 32]` iff `p.wk_version == genesis_wk_version`),
/// workspace identity match, strict `wk_version` increment, `prev_commitment_hash` linkage,
/// monotonic `authority_seq`, and `next`'s Ed25519 signature under `next_signer_vk`.
pub fn verify_wkek_epoch_commitment_transition(
    genesis_wk_version: u32,
    prev: Option<&WkekEpochCommitment>,
    next: &WkekEpochCommitment,
    next_signer_vk: &Ed25519VerifyingKey,
) -> Result<[u8; 32], CryptoError> {
    match prev {
        None => verify_wkek_epoch_commitment_against_prev_pin(
            genesis_wk_version,
            None,
            next,
            next_signer_vk,
        ),
        Some(prev_c) => {
            if next.workspace_id != prev_c.workspace_id {
                return Err(CryptoError::EnvelopeValidationFailed(format!(
                    "WKEK epoch commitment workspace_id mismatch: expected `{}`, got `{}`",
                    prev_c.workspace_id, next.workspace_id
                )));
            }
            let prev_is_zero = bool::from(prev_c.prev_commitment_hash.ct_eq(&[0u8; 32]));
            if prev_c.wk_version == genesis_wk_version && !prev_is_zero {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "previous genesis WKEK epoch commitment must have all-zero prev_commitment_hash"
                        .to_owned(),
                ));
            }
            if prev_c.wk_version > genesis_wk_version && prev_is_zero {
                return Err(CryptoError::EnvelopeValidationFailed(
                    "previous non-genesis WKEK epoch commitment must not have all-zero prev_commitment_hash"
                        .to_owned(),
                ));
            }
            let prev_hash = prev_c.commitment_hash()?;
            verify_wkek_epoch_commitment_against_prev_pin(
                genesis_wk_version,
                Some((prev_c.wk_version, prev_hash, prev_c.authority_seq)),
                next,
                next_signer_vk,
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use hkdf::Hkdf;

    use super::*;
    use crate::envelope::{
        HybridClientKeyPair, ML_KEM_768_PUBLIC_KEY_LEN, PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
    };
    use crate::memory::MemoryLockPolicy;
    use crate::signing::{
        ML_DSA_65_SIGNATURE_LEN, PACKED_V3_ED25519_SEED_OFFSET,
        ed25519_verifying_key_from_packed_v3,
    };

    fn make_key(seed_byte: u8) -> Ed25519SigningKey {
        let seed =
            SecretBuffer::with_policy([seed_byte; 32], MemoryLockPolicy::BestEffort).unwrap();
        Ed25519SigningKey::from_secret_buffer(seed).unwrap()
    }

    fn make_hybrid_recipient(user_id: &str, device_id: &str, seed: u8) -> WkekRecipientDevice {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dpk = make_key(seed).verifying_key().unwrap();
        WkekRecipientDevice {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *kp.public_key().x25519.as_bytes(),
            public_key_mlkem768: kp.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: dpk,
        }
    }

    fn make_classical_recipient(user_id: &str, device_id: &str, seed: u8) -> WkekRecipientDevice {
        let dpk = make_key(seed).verifying_key().unwrap();
        WkekRecipientDevice {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519,
            public_key_x25519: [seed.wrapping_add(7); 32],
            public_key_mlkem768: Vec::new(),
            device_signing_pk: dpk,
        }
    }

    #[test]
    fn domain_constants_match_adr_005_verbatim() {
        assert_eq!(
            WKEK_RECIPIENT_ROSTER_DOMAIN,
            b"veil-v1-wkek-recipient-roster\0"
        );
        assert_eq!(WKEK_RECIPIENT_ROSTER_DOMAIN.len(), 30);

        // CRITICAL: salt has NO trailing NUL byte!
        assert_eq!(WKEK_KEY_COMMITMENT_SALT, b"veil-v1-wkek-commitment-salt");
        assert_eq!(WKEK_KEY_COMMITMENT_SALT.len(), 28);
        assert_ne!(WKEK_KEY_COMMITMENT_SALT[27], 0);

        assert_eq!(
            WKEK_KEY_COMMITMENT_INFO_PREFIX,
            b"veil-v1-wkek-commitment-info\0"
        );
        assert_eq!(WKEK_KEY_COMMITMENT_INFO_PREFIX.len(), 29);

        assert_eq!(
            WKEK_EPOCH_COMMITMENT_DOMAIN,
            b"veil-v1-wkek-epoch-commitment\0"
        );
        assert_eq!(WKEK_EPOCH_COMMITMENT_DOMAIN.len(), 30);

        assert_eq!(
            WKEK_EPOCH_COMMITMENT_HASH_DOMAIN,
            b"veil-v1-wkek-epoch-commitment-hash\0"
        );
        assert_eq!(WKEK_EPOCH_COMMITMENT_HASH_DOMAIN.len(), 35);
    }

    #[test]
    fn wkek_commitment_exact_byte_layout_golden_vectors_rsk_and_dsk() {
        let dev1 = make_classical_recipient("usr_alice", "dev_1", 0x11);
        let dev2 = make_hybrid_recipient("usr_bob", "dev_2", 0x22);
        let devices = vec![dev1.clone(), dev2.clone()];

        // 1. Hand-verify recipient_devices_hash
        let mut expected_roster = Vec::new();
        expected_roster.extend_from_slice(b"veil-v1-wkek-recipient-roster\0");
        expected_roster.extend_from_slice(&2u32.to_be_bytes());
        for d in &devices {
            expected_roster.extend_from_slice(&(d.user_id.len() as u64).to_be_bytes());
            expected_roster.extend_from_slice(d.user_id.as_bytes());
            expected_roster.extend_from_slice(&(d.device_id.len() as u64).to_be_bytes());
            expected_roster.extend_from_slice(d.device_id.as_bytes());
            expected_roster.push(d.kem_algorithm.wire_id());
            expected_roster.extend_from_slice(&d.public_key_x25519);
            expected_roster.extend_from_slice(&(d.public_key_mlkem768.len() as u64).to_be_bytes());
            expected_roster.extend_from_slice(&d.public_key_mlkem768);
            expected_roster.extend_from_slice(d.device_signing_pk.as_bytes());
        }
        let expected_rdh: [u8; 32] = Sha256::digest(&expected_roster).into();
        let actual_rdh = compute_recipient_devices_hash(&devices).unwrap();
        assert_eq!(actual_rdh, expected_rdh);

        // 2. Hand-verify wkek_key_commitment via raw Hkdf::<Sha256>
        let wkek_raw = [0x5Au8; 32];
        let wkek = SecretBuffer::with_policy(wkek_raw, MemoryLockPolicy::BestEffort).unwrap();
        let prev_commit_hash = [0u8; 32];
        let auth_hash = [0x33u8; 32];

        let mut expected_info = Vec::new();
        expected_info.extend_from_slice(b"veil-v1-wkek-commitment-info\0");
        expected_info.extend_from_slice(&12u64.to_be_bytes());
        expected_info.extend_from_slice(b"ws_golden_01");
        expected_info.extend_from_slice(&1u32.to_be_bytes());
        expected_info.extend_from_slice(&prev_commit_hash);
        expected_info.extend_from_slice(&1u64.to_be_bytes());
        expected_info.extend_from_slice(&auth_hash);
        expected_info.push(1u8); // MixedClassical
        expected_info.push(2u8); // ChaCha20Poly1305
        expected_info.extend_from_slice(&expected_rdh);

        let hk = Hkdf::<Sha256>::new(Some(b"veil-v1-wkek-commitment-salt"), &wkek_raw);
        let mut expected_wkc = [0u8; 32];
        hk.expand(&expected_info, &mut expected_wkc).unwrap();

        let actual_wkc = compute_wkek_key_commitment(
            &wkek,
            "ws_golden_01",
            1,
            &prev_commit_hash,
            1,
            &auth_hash,
            WkekWrapPosture::MixedClassical,
            CipherSuite::ChaCha20Poly1305,
            &actual_rdh,
        )
        .unwrap();
        assert_eq!(actual_wkc, expected_wkc);

        // 3. Golden transcript for RSK_signer (signer_roster_seq = 0, signer_device_id = None)
        let rsk = make_key(0x44);
        let rpk = rsk.verifying_key().unwrap();
        let c_rsk = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: "ws_golden_01".to_owned(),
                wk_version: 1,
                prev_commitment_hash: prev_commit_hash,
                authority_seq: 1,
                authority_statement_hash: auth_hash,
                wrap_posture: WkekWrapPosture::MixedClassical,
                payload_cipher_suite: CipherSuite::ChaCha20Poly1305,
                recipient_devices_hash: actual_rdh,
                wkek_key_commitment: actual_wkc,
                issued_at: 1_700_005_000,
                signer_user_id: "usr_alice".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 0,
                signer_device_id: None,
            },
            &rsk,
        )
        .unwrap();

        let t_rsk = encode_wkek_epoch_commitment_transcript(&c_rsk).unwrap();
        let mut exp_t = Vec::new();
        exp_t.extend_from_slice(b"veil-v1-wkek-epoch-commitment\0");
        exp_t.extend_from_slice(&1u16.to_be_bytes());
        exp_t.push(1u8);
        exp_t.extend_from_slice(&12u64.to_be_bytes());
        exp_t.extend_from_slice(b"ws_golden_01");
        exp_t.extend_from_slice(&1u32.to_be_bytes());
        exp_t.extend_from_slice(&prev_commit_hash);
        exp_t.extend_from_slice(&1u64.to_be_bytes());
        exp_t.extend_from_slice(&auth_hash);
        exp_t.push(1u8);
        exp_t.push(2u8);
        exp_t.extend_from_slice(&actual_rdh);
        exp_t.extend_from_slice(&actual_wkc);
        exp_t.extend_from_slice(&1_700_005_000i64.to_be_bytes());
        exp_t.extend_from_slice(&9u64.to_be_bytes());
        exp_t.extend_from_slice(b"usr_alice");
        exp_t.extend_from_slice(&1u64.to_be_bytes());
        exp_t.extend_from_slice(&0u64.to_be_bytes());
        exp_t.extend_from_slice(&0u64.to_be_bytes()); // empty signer_device_id
        assert_eq!(t_rsk, exp_t);

        let mut ch = Sha256::new();
        ch.update(b"veil-v1-wkek-epoch-commitment-hash\0");
        ch.update(&exp_t);
        let expected_ch: [u8; 32] = ch.finalize().into();

        assert_eq!(
            verify_wkek_epoch_commitment(&c_rsk, &rpk).unwrap(),
            expected_ch
        );
        assert!(c_rsk.verify_wkek_key_commitment(&wkek).is_ok());
        assert_eq!(
            decode_wkek_epoch_commitment_transcript(&t_rsk, c_rsk.signature, None).unwrap(),
            c_rsk
        );

        // 4. DSK_signer via Keystore v3 packed 128-byte SecretBuffer matches Ed25519SigningKey
        let mut packed_raw = [0xABu8; PACKED_V3_KEYSTORE_PLAINTEXT_LEN];
        packed_raw[PACKED_V3_ED25519_SEED_OFFSET..PACKED_V3_ED25519_SEED_OFFSET + 32]
            .copy_from_slice(&[0x77u8; 32]);
        let packed_v3 =
            SecretBuffer::with_policy(packed_raw, MemoryLockPolicy::BestEffort).unwrap();
        let dsk = make_key(0x77);
        let dpk = ed25519_verifying_key_from_packed_v3(&packed_v3).unwrap();
        assert_eq!(dpk, dsk.verifying_key().unwrap());

        let u_dsk = UnsignedWkekEpochCommitment {
            workspace_id: "ws_golden_01".to_owned(),
            wk_version: 2,
            prev_commitment_hash: expected_ch,
            authority_seq: 1,
            authority_statement_hash: auth_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: actual_rdh,
            wkek_key_commitment: actual_wkc,
            issued_at: 1_700_005_100,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 3,
            signer_device_id: Some("dev_1".to_owned()),
        };
        let c_dsk_a = sign_wkek_epoch_commitment(u_dsk.clone(), &dsk).unwrap();
        let c_dsk_b = sign_wkek_epoch_commitment_with_packed_v3(u_dsk, &packed_v3).unwrap();
        assert_eq!(c_dsk_a, c_dsk_b);
        assert!(verify_wkek_epoch_commitment_transition(1, Some(&c_rsk), &c_dsk_b, &dpk).is_ok());
    }

    #[test]
    fn recipient_devices_hash_rejects_empty_unsorted_dups_and_bad_keys() {
        assert!(compute_recipient_devices_hash(&[]).is_err());

        let a1 = make_classical_recipient("usr_a", "dev_1", 1);
        let a2 = make_hybrid_recipient("usr_a", "dev_2", 2);
        let b1 = make_hybrid_recipient("usr_b", "dev_1", 3);

        assert!(compute_recipient_devices_hash(&[a1.clone(), a2.clone(), b1.clone()]).is_ok());
        // Unsorted user_id
        assert!(compute_recipient_devices_hash(&[b1, a1.clone()]).is_err());
        // Unsorted device_id within same user_id
        assert!(compute_recipient_devices_hash(&[a2.clone(), a1.clone()]).is_err());
        // Duplicate (user_id, device_id)
        assert!(compute_recipient_devices_hash(&[a1.clone(), a1.clone()]).is_err());

        // Classical with non-empty mlkem
        let mut bad_cl = a1.clone();
        bad_cl.public_key_mlkem768 = vec![1, 2, 3];
        assert!(compute_recipient_devices_hash(&[bad_cl]).is_err());

        // Hybrid with non-canonical FIPS 203 mlkem
        let mut bad_pq = a2.clone();
        bad_pq.public_key_mlkem768 = vec![0xff; ML_KEM_768_PUBLIC_KEY_LEN];
        assert!(compute_recipient_devices_hash(&[bad_pq]).is_err());

        // StrictPqHybrid posture check rejects mixed list
        assert!(
            validate_recipient_devices_for_posture(
                WkekWrapPosture::StrictPqHybrid,
                &[a1, a2.clone()]
            )
            .is_err()
        );
        assert!(
            validate_recipient_devices_for_posture(WkekWrapPosture::StrictPqHybrid, &[a2]).is_ok()
        );
    }

    #[test]
    fn wkek_key_commitment_binds_all_fields_and_fails_closed_on_purged_or_wrong_wkek() {
        let mut wkek =
            SecretBuffer::with_policy([0x42u8; 32], MemoryLockPolicy::BestEffort).unwrap();
        let wkek_flip = {
            let mut b = [0x42u8; 32];
            b[0] ^= 0x01;
            SecretBuffer::with_policy(b, MemoryLockPolicy::BestEffort).unwrap()
        };
        let short_wkek =
            SecretBuffer::with_policy([0x42u8; 16], MemoryLockPolicy::BestEffort).unwrap();

        let prev = [0x11u8; 32];
        let auth = [0x22u8; 32];
        let rdh = [0x33u8; 32];

        let base = compute_wkek_key_commitment(
            &wkek,
            "ws_1",
            2,
            &prev,
            3,
            &auth,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rdh,
        )
        .unwrap();

        // Wrong WKEK fails closed
        assert!(
            verify_wkek_key_commitment(
                &wkek_flip,
                "ws_1",
                2,
                &prev,
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
                &base,
            )
            .is_err()
        );

        // Wrong key length fails closed
        assert_eq!(
            compute_wkek_key_commitment(
                &short_wkek,
                "ws_1",
                2,
                &prev,
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
            ),
            Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 16
            })
        );

        // Flipping every single bound field changes commitment
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_2",
                2,
                &prev,
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
            )
            .unwrap(),
            base
        );
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                3,
                &prev,
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
            )
            .unwrap(),
            base
        );
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                2,
                &[0x12u8; 32],
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
            )
            .unwrap(),
            base
        );
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                2,
                &prev,
                4,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
            )
            .unwrap(),
            base
        );
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                2,
                &prev,
                3,
                &[0x23u8; 32],
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
            )
            .unwrap(),
            base
        );
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                2,
                &prev,
                3,
                &auth,
                WkekWrapPosture::MixedClassical,
                CipherSuite::Aes256Gcm,
                &rdh,
            )
            .unwrap(),
            base
        );
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                2,
                &prev,
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::ChaCha20Poly1305,
                &rdh,
            )
            .unwrap(),
            base
        );
        assert_ne!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                2,
                &prev,
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &[0x34u8; 32],
            )
            .unwrap(),
            base
        );

        // Purged SecretBuffer -> SecretPurged
        wkek.purge();
        assert_eq!(
            compute_wkek_key_commitment(
                &wkek,
                "ws_1",
                2,
                &prev,
                3,
                &auth,
                WkekWrapPosture::StrictPqHybrid,
                CipherSuite::Aes256Gcm,
                &rdh,
            ),
            Err(CryptoError::SecretPurged)
        );
    }

    #[test]
    fn wkek_commitment_chain_and_structural_invariants() {
        let key = make_key(0x55);
        let vk = key.verifying_key().unwrap();

        // Reject invalid signer_roster_seq / signer_device_id combinations
        for (seq, dev) in [
            (0, Some("dev_1".to_owned())),
            (1, None),
            (1, Some(String::new())),
        ] {
            assert!(
                sign_wkek_epoch_commitment(
                    UnsignedWkekEpochCommitment {
                        workspace_id: "ws_chain".to_owned(),
                        wk_version: 5,
                        prev_commitment_hash: [0u8; 32],
                        authority_seq: 1,
                        authority_statement_hash: [0x11; 32],
                        wrap_posture: WkekWrapPosture::StrictPqHybrid,
                        payload_cipher_suite: CipherSuite::Aes256Gcm,
                        recipient_devices_hash: [0x22; 32],
                        wkek_key_commitment: [0x33; 32],
                        issued_at: 100,
                        signer_user_id: "usr_owner".to_owned(),
                        signer_root_generation: 1,
                        signer_roster_seq: seq,
                        signer_device_id: dev,
                    },
                    &key,
                )
                .is_err()
            );
        }

        // Valid migrated genesis at genesis_wk_version = 5
        let c5 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: "ws_chain".to_owned(),
                wk_version: 5,
                prev_commitment_hash: [0u8; 32],
                authority_seq: 2,
                authority_statement_hash: [0x11; 32],
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: [0x22; 32],
                wkek_key_commitment: [0x33; 32],
                issued_at: 100,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 0,
                signer_device_id: None,
            },
            &key,
        )
        .unwrap();
        let h5 = verify_wkek_epoch_commitment_transition(5, None, &c5, &vk).unwrap();

        // Genesis with wrong genesis_wk_version rejected
        assert!(verify_wkek_epoch_commitment_transition(1, None, &c5, &vk).is_err());

        // Genesis with non-zero prev_commitment_hash rejected
        let c5_bad_prev = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: "ws_chain".to_owned(),
                wk_version: 5,
                prev_commitment_hash: [0xaa; 32],
                authority_seq: 2,
                authority_statement_hash: [0x11; 32],
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: [0x22; 32],
                wkek_key_commitment: [0x33; 32],
                issued_at: 100,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 0,
                signer_device_id: None,
            },
            &key,
        )
        .unwrap();
        assert!(verify_wkek_epoch_commitment_transition(5, None, &c5_bad_prev, &vk).is_err());

        // Forged genesis reset at wk_version = 6 rejected
        let c6_reset = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: "ws_chain".to_owned(),
                wk_version: 6,
                prev_commitment_hash: [0u8; 32],
                authority_seq: 2,
                authority_statement_hash: [0x11; 32],
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: [0x22; 32],
                wkek_key_commitment: [0x34; 32],
                issued_at: 101,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 0,
                signer_device_id: None,
            },
            &key,
        )
        .unwrap();
        assert!(verify_wkek_epoch_commitment_transition(5, Some(&c5), &c6_reset, &vk).is_err());

        // Authority_seq regression (2 -> 1) rejected
        let c6_auth_reg = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: "ws_chain".to_owned(),
                wk_version: 6,
                prev_commitment_hash: h5,
                authority_seq: 1,
                authority_statement_hash: [0x10; 32],
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: [0x22; 32],
                wkek_key_commitment: [0x34; 32],
                issued_at: 101,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 0,
                signer_device_id: None,
            },
            &key,
        )
        .unwrap();
        assert!(verify_wkek_epoch_commitment_transition(5, Some(&c5), &c6_auth_reg, &vk).is_err());

        // Valid wk_version = 6 (same authority_seq = 2) -> PASS
        let c6 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: "ws_chain".to_owned(),
                wk_version: 6,
                prev_commitment_hash: h5,
                authority_seq: 2,
                authority_statement_hash: [0x11; 32],
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: [0x22; 32],
                wkek_key_commitment: [0x34; 32],
                issued_at: 101,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 0,
                signer_device_id: None,
            },
            &key,
        )
        .unwrap();
        assert!(verify_wkek_epoch_commitment_transition(5, Some(&c5), &c6, &vk).is_ok());

        // Phase-2 sig_alg & spurious pq_signature rejected fail-closed
        let mut c6_p2 = c6.clone();
        c6_p2.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
        assert!(matches!(
            verify_wkek_epoch_commitment(&c6_p2, &vk),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        let mut c6_with_pq_sig = c6;
        c6_with_pq_sig.pq_signature = Some(vec![0u8; ML_DSA_65_SIGNATURE_LEN]);
        assert!(verify_wkek_epoch_commitment(&c6_with_pq_sig, &vk).is_err());
    }

    #[test]
    fn t5_packed_v3_commitment_signing_rejects_root_authorship_or_missing_device_id() {
        let mut raw = [0u8; 128];
        raw[96..128].copy_from_slice(&[0x42u8; 32]);
        let packed = SecretBuffer::with_policy(raw, MemoryLockPolicy::BestEffort).unwrap();

        let base = UnsignedWkekEpochCommitment {
            workspace_id: "ws_packed_v3_guard".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: [0x11; 32],
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: [0x22; 32],
            wkek_key_commitment: [0x33; 32],
            issued_at: 1_700_000_000,
            signer_user_id: "usr_owner".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 0,
            signer_device_id: None,
        };

        // signer_roster_seq == 0 with signer_device_id == None (claims root authorship) -> reject
        let err_root =
            sign_wkek_epoch_commitment_with_packed_v3(base.clone(), &packed).unwrap_err();
        assert!(matches!(err_root, CryptoError::EnvelopeValidationFailed(_)));

        // signer_roster_seq == 0 with signer_device_id == Some(...) -> reject
        let mut seq0_with_dev = base.clone();
        seq0_with_dev.signer_device_id = Some("dev_1".to_owned());
        let err_seq0 =
            sign_wkek_epoch_commitment_with_packed_v3(seq0_with_dev, &packed).unwrap_err();
        assert!(matches!(err_seq0, CryptoError::EnvelopeValidationFailed(_)));

        // signer_roster_seq >= 1 with signer_device_id == None -> reject
        let mut seq1_no_dev = base.clone();
        seq1_no_dev.signer_roster_seq = 1;
        let err_no_dev =
            sign_wkek_epoch_commitment_with_packed_v3(seq1_no_dev, &packed).unwrap_err();
        assert!(matches!(
            err_no_dev,
            CryptoError::EnvelopeValidationFailed(_)
        ));

        // Valid device-signed (signer_roster_seq >= 1 && signer_device_id == Some(...)) -> succeed
        let mut valid_dev = base;
        valid_dev.signer_roster_seq = 1;
        valid_dev.signer_device_id = Some("dev_1".to_owned());
        let signed = sign_wkek_epoch_commitment_with_packed_v3(valid_dev, &packed).unwrap();
        let dsk_seed =
            SecretBuffer::with_policy([0x42u8; 32], MemoryLockPolicy::BestEffort).unwrap();
        let dsk = Ed25519SigningKey::from_secret_buffer(dsk_seed).unwrap();
        let dpk = dsk.verifying_key().unwrap();
        assert!(verify_wkek_epoch_commitment(&signed, &dpk).is_ok());
    }
}
