//! Out-of-band Short Authentication Strings (SAS), Epic `#124` device pairing digests,
//! pure-Rust RFC 4648 Base32, offline 256-bit Recovery Key HKDF, and pure-Rust BIP-0350
//! Bech32m (`veilrec1...`) paper-key codecs (ADR-005 §3.1.4–§3.1.5).
//!
//! # Security Properties
//! - Zero external crates added (`#![forbid(unsafe_code)]`, pure Rust).
//! - Constant-time SAS and pairing digest comparisons via [`subtle::ConstantTimeEq`].
//! - All Bech32m encode/decode intermediate buffers are wrapped in [`Zeroizing`] and followed
//!   unconditionally by [`scrub_stack_frame`] on both `Ok` and `Err` paths.
//! - Offline Recovery Key HKDF binds `sig_alg` and `user_id` using ADR-005 §3.1.5's exact
//!   salt (`b"veil-v1-recovery-root-seed\0"`).

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{
    X25519_PUBLIC_KEY_LEN, append_len_prefixed, derive_subkey, generate_symmetric_key,
    scrub_stack_frame, validate_x25519_public_key_contributory,
};
use crate::error::CryptoError;
use crate::memory::{MemoryLockPolicy, SecretBuffer};
use crate::signing::{
    ED25519_SEED_LEN, Ed25519SigningKey, Ed25519VerifyingKey, RosterKemAlgorithm, SigningAlgorithm,
    validate_kem_mlkem_key,
};

/// Verbatim domain separator for out-of-band account root identity SAS (ADR-005 §2.3, §3.1.4).
pub const IDENTITY_SAS_DOMAIN: &[u8] = b"veil-v1-identity-sas\0";

/// Verbatim domain separator for Epic `#124` device pairing digests & SAS (ADR-005 §2.3, §3.1.5).
pub const DEVICE_PAIRING_SAS_DOMAIN: &[u8] = b"veil-v1-device-pairing-sas\0";

/// Verbatim HKDF-SHA256 salt for offline Recovery Key root seed derivation
/// (ADR-005 §2.3, §3.1.5 — WITH trailing NUL byte).
pub const RECOVERY_ROOT_SEED_HKDF_SALT: &[u8] = b"veil-v1-recovery-root-seed\0";

/// Truncated digest byte length formatted into an 8×4 Base32 SAS (`20B` = 160 bits >= 15B min).
pub const SAS_TRUNCATED_BYTES: usize = 20;

/// Formatted 8×4 SAS ASCII length (`8 * 4 + 7 = 39` characters).
pub const SAS_FORMATTED_LEN: usize = 39;

/// Offline Recovery Key length in bytes (`32B` = 256 bits, ADR-005 §3.1.5).
pub const RECOVERY_KEY_LEN: usize = 32;

/// Canonical BIP-0350 Bech32m human-readable part (HRP) for Veil offline recovery paper keys.
pub const RECOVERY_KEY_BECH32M_HRP: &str = "veilrec";

/// Canonical encoded length of a 256-bit `veilrec1...` Bech32m recovery key:
/// `7 (hrp) + 1 ('1') + 52 (256 bits -> 5-bit groups) + 6 (checksum) = 66` ASCII chars.
pub const RECOVERY_KEY_BECH32M_LEN: usize = 66;

/// BIP-0350 Bech32m checksum target constant (`0x2bc8_30a3`).
pub const BECH32M_CONST: u32 = 0x2bc8_30a3;

/// Maximum permitted Bech32/Bech32m string length per BIP-0173 / BIP-0350 (`90` chars).
pub const BECH32_MAX_LEN: usize = 90;

const BASE32_RFC4648_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];
const BECH32_CHECKSUM_LEN: usize = 6;

// ---------------------------------------------------------------------------
// Pure-Rust RFC 4648 Base32 & 8x4 SAS Formatting / Constant-Time Comparison
// ---------------------------------------------------------------------------

/// Encodes `data` into uppercase RFC 4648 Base32 (`A-Z2-7`) without `=` padding.
#[must_use]
pub fn encode_base32_rfc4648(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let out_len = (data.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(out_len);

    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(char::from(BASE32_RFC4648_ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        out.push(char::from(BASE32_RFC4648_ALPHABET[idx]));
    }
    out
}

/// Formats a 20-byte (160-bit) truncated digest into an 8-group × 4-char Base32 SAS:
/// `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (39 ASCII characters).
#[must_use]
pub fn format_sas_8x4(bytes: &[u8; SAS_TRUNCATED_BYTES]) -> String {
    let raw = encode_base32_rfc4648(bytes);
    let raw_bytes = raw.as_bytes();
    let mut formatted = String::with_capacity(SAS_FORMATTED_LEN);
    for (group_idx, chunk) in raw_bytes.chunks(4).enumerate() {
        if group_idx > 0 {
            formatted.push('-');
        }
        for &b in chunk {
            formatted.push(char::from(b));
        }
    }
    formatted
}

/// Normalizes a user-entered SAS string by stripping `'-'` and `' '` separators,
/// uppercasing ASCII letters, validating RFC 4648 Base32 characters (`A-Z`, `2-7`),
/// and enforcing an exact length of 32 Base32 symbols (`160` bits).
pub fn normalize_sas_code(input: &str) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    let mut count = 0usize;
    for b in input.bytes() {
        if b == b'-' || b == b' ' {
            continue;
        }
        let upper = b.to_ascii_uppercase();
        if !(upper.is_ascii_uppercase() || (b'2'..=b'7').contains(&upper)) {
            return Err(CryptoError::InvalidMetadata(
                "SAS contains invalid non-Base32 character".to_owned(),
            ));
        }
        if count >= 32 {
            return Err(CryptoError::InvalidMetadata(
                "SAS exceeds expected 32 Base32 characters".to_owned(),
            ));
        }
        out[count] = upper;
        count += 1;
    }
    if count != 32 {
        return Err(CryptoError::InvalidMetadata(format!(
            "SAS must contain exactly 32 Base32 characters, got {count}"
        )));
    }
    Ok(out)
}

/// Normalizes two 8×4 SAS strings (ignoring hyphens, spaces, and ASCII case) and compares
/// them in constant time via [`subtle::ConstantTimeEq`].
#[must_use]
pub fn verify_sas_constant_time(expected_sas: &str, candidate_sas: &str) -> bool {
    let (Ok(a), Ok(b)) = (
        normalize_sas_code(expected_sas),
        normalize_sas_code(candidate_sas),
    ) else {
        return false;
    };
    bool::from(a.ct_eq(&b))
}

/// Compares two 32-byte digests in constant time via [`subtle::ConstantTimeEq`].
#[must_use]
pub fn constant_time_eq_digest(expected: &[u8; 32], candidate: &[u8; 32]) -> bool {
    bool::from(expected.ct_eq(candidate))
}

/// Compares two arbitrary byte slices in constant time via [`subtle::ConstantTimeEq`].
#[must_use]
pub fn constant_time_eq_bytes(expected: &[u8], candidate: &[u8]) -> bool {
    bool::from(expected.ct_eq(candidate))
}

// ---------------------------------------------------------------------------
// Identity SAS (ADR-005 §3.1.4)
// ---------------------------------------------------------------------------

/// Computes the full 32-byte Identity SAS SHA-256 digest binding `(user_id, sig_alg, root_pk)`
/// (ADR-005 §3.1.4).
pub fn compute_identity_sas_digest(
    user_id: &str,
    sig_alg: SigningAlgorithm,
    root_pk: &[u8],
) -> Result<[u8; 32], CryptoError> {
    if user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "identity SAS user_id must not be empty".to_owned(),
        ));
    }
    sig_alg.ensure_phase1_supported()?;
    let _ = Ed25519VerifyingKey::try_from_slice(root_pk)?;

    let mut payload =
        Vec::with_capacity(IDENTITY_SAS_DOMAIN.len() + 8 + user_id.len() + 1 + 8 + root_pk.len());
    payload.extend_from_slice(IDENTITY_SAS_DOMAIN);
    append_len_prefixed(&mut payload, user_id.as_bytes());
    payload.push(sig_alg.wire_id());
    append_len_prefixed(&mut payload, root_pk);

    Ok(Sha256::digest(&payload).into())
}

/// Computes the 8×4 Base32 human-verifiable Account Root Identity SAS (ADR-005 §3.1.4).
pub fn compute_identity_sas(
    user_id: &str,
    sig_alg: SigningAlgorithm,
    root_pk: &[u8],
) -> Result<String, CryptoError> {
    let digest = compute_identity_sas_digest(user_id, sig_alg, root_pk)?;
    let truncated: [u8; SAS_TRUNCATED_BYTES] =
        digest[..SAS_TRUNCATED_BYTES].try_into().map_err(|_| {
            CryptoError::InvalidMetadata("failed to slice identity SAS digest".to_owned())
        })?;
    Ok(format_sas_8x4(&truncated))
}

// ---------------------------------------------------------------------------
// Epic #124 Device Pairing Digest & SAS (ADR-005 §3.1.5)
// ---------------------------------------------------------------------------

/// Computes the full 32-byte Epic `#124` Device Pairing SHA-256 digest (QR payload)
/// binding `(user_id, device_id, kem_alg, pk_x25519, pk_mlkem768, device_signing_pk)`
/// (ADR-005 §3.1.5).
pub fn compute_device_pairing_digest(
    user_id: &str,
    device_id: &str,
    kem_alg: RosterKemAlgorithm,
    pk_x25519: &[u8; X25519_PUBLIC_KEY_LEN],
    pk_mlkem768: &[u8],
    device_signing_pk: &Ed25519VerifyingKey,
) -> Result<[u8; 32], CryptoError> {
    if user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device pairing user_id must not be empty".to_owned(),
        ));
    }
    if device_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device pairing device_id must not be empty".to_owned(),
        ));
    }
    validate_x25519_public_key_contributory(pk_x25519)?;
    validate_kem_mlkem_key(kem_alg, pk_mlkem768)?;
    let _ = Ed25519VerifyingKey::try_from_bytes(*device_signing_pk.as_bytes())?;

    let mut payload = Vec::with_capacity(
        DEVICE_PAIRING_SAS_DOMAIN.len()
            + 8
            + user_id.len()
            + 8
            + device_id.len()
            + 1
            + 32
            + 8
            + pk_mlkem768.len()
            + 32,
    );
    payload.extend_from_slice(DEVICE_PAIRING_SAS_DOMAIN);
    append_len_prefixed(&mut payload, user_id.as_bytes());
    append_len_prefixed(&mut payload, device_id.as_bytes());
    payload.push(kem_alg.wire_id());
    payload.extend_from_slice(pk_x25519);
    append_len_prefixed(&mut payload, pk_mlkem768);
    payload.extend_from_slice(device_signing_pk.as_bytes());

    Ok(Sha256::digest(&payload).into())
}

/// Formats an 8×4 Base32 device pairing SAS directly from a 32-byte `pairing_digest`.
#[must_use]
pub fn format_device_pairing_sas_from_digest(digest: &[u8; 32]) -> String {
    let mut truncated = [0u8; SAS_TRUNCATED_BYTES];
    truncated.copy_from_slice(&digest[..SAS_TRUNCATED_BYTES]);
    format_sas_8x4(&truncated)
}

/// Computes the 8×4 Base32 Epic `#124` Device Pairing SAS directly from device public keys.
pub fn compute_device_pairing_sas(
    user_id: &str,
    device_id: &str,
    kem_alg: RosterKemAlgorithm,
    pk_x25519: &[u8; X25519_PUBLIC_KEY_LEN],
    pk_mlkem768: &[u8],
    device_signing_pk: &Ed25519VerifyingKey,
) -> Result<String, CryptoError> {
    let digest = compute_device_pairing_digest(
        user_id,
        device_id,
        kem_alg,
        pk_x25519,
        pk_mlkem768,
        device_signing_pk,
    )?;
    Ok(format_device_pairing_sas_from_digest(&digest))
}

/// Compares two 32-byte Epic `#124` pairing digests (QR scans) in constant time.
#[must_use]
pub fn verify_device_pairing_digest(expected: &[u8; 32], actual: &[u8; 32]) -> bool {
    constant_time_eq_digest(expected, actual)
}

/// Verifies a user-confirmed 8×4 pairing SAS against a locally computed 32-byte `pairing_digest`
/// in constant time.
#[must_use]
pub fn verify_device_pairing_sas(expected_sas: &str, actual_digest: &[u8; 32]) -> bool {
    let actual_sas = format_device_pairing_sas_from_digest(actual_digest);
    verify_sas_constant_time(expected_sas, &actual_sas)
}

// ---------------------------------------------------------------------------
// Offline 256-bit Recovery Key HKDF (ADR-005 §3.1.5)
// ---------------------------------------------------------------------------

/// Generates a fresh 256-bit (`32B`) offline Recovery Key inside a swap-pinned [`SecretBuffer`].
pub fn generate_recovery_key(policy: MemoryLockPolicy) -> Result<SecretBuffer, CryptoError> {
    generate_symmetric_key(policy)
}

/// Deterministically derives an algorithm-labeled account root seed inside a swap-pinned
/// [`SecretBuffer`] from a 256-bit offline Recovery Key (ADR-005 §3.1.5):
///
/// `HKDF-SHA256(ikm = recovery_key, salt = b"veil-v1-recovery-root-seed\0", info = u8(sig_alg) || u64_be(len(user_id)) || utf8(user_id))`
pub fn derive_recovery_root_seed(
    recovery_key: &SecretBuffer,
    sig_alg: SigningAlgorithm,
    user_id: &str,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    if user_id.is_empty() {
        return Err(CryptoError::KeyDerivationFailed(
            "recovery root seed derivation requires non-empty user_id".to_owned(),
        ));
    }
    sig_alg.ensure_phase1_supported()?;
    let _ = recovery_key.try_as_array::<RECOVERY_KEY_LEN>()?;

    let mut info = Vec::with_capacity(1 + 8 + user_id.len());
    info.push(sig_alg.wire_id());
    append_len_prefixed(&mut info, user_id.as_bytes());

    derive_subkey(
        recovery_key,
        Some(RECOVERY_ROOT_SEED_HKDF_SALT),
        &info,
        ED25519_SEED_LEN,
        policy,
    )
}

/// Deterministically derives a Phase 1 Ed25519 account root signing key (`RSK_u`) inside a
/// swap-pinned [`Ed25519SigningKey`] from a 256-bit offline Recovery Key (ADR-005 §3.1.5).
pub fn derive_recovery_ed25519_key(
    recovery_key: &SecretBuffer,
    user_id: &str,
    policy: MemoryLockPolicy,
) -> Result<Ed25519SigningKey, CryptoError> {
    let seed = derive_recovery_root_seed(recovery_key, SigningAlgorithm::Ed25519, user_id, policy)?;
    Ed25519SigningKey::from_secret_buffer(seed)
}

// ---------------------------------------------------------------------------
// Pure-Rust BIP-0350 Bech32m (`veilrec1...`) Recovery Paper Key Codec
// ---------------------------------------------------------------------------

fn bech32_polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &generator) in BECH32_GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= generator;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp_lower: &str) -> Vec<u8> {
    let bytes = hrp_lower.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 2 + 1);
    for &b in bytes {
        out.push(b >> 5);
    }
    out.push(0);
    for &b in bytes {
        out.push(b & 0x1f);
    }
    out
}

fn bech32_decode_char(c: u8) -> Option<u8> {
    for (idx, &ch) in BECH32_CHARSET.iter().enumerate() {
        if ch == c {
            return u8::try_from(idx).ok();
        }
    }
    None
}

fn convert_bits_8_to_5_pad(input: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity((input.len() * 8).div_ceil(5)));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in input {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 0x1f) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 0x1f) as u8);
    }
    acc.zeroize();
    out
}

fn convert_bits_5_to_8_nopad(input: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut out = Zeroizing::new(Vec::with_capacity((input.len() * 5) / 8));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &val in input {
        if val >= 32 {
            acc.zeroize();
            return Err(CryptoError::InvalidMetadata(
                "Bech32m 5-bit symbol out of range".to_owned(),
            ));
        }
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Reject excess zero padding groups (>= 5 bits) or any non-zero trailing padding bits
    // to eliminate Bech32m encoding malleability.
    let bad_pad = bits >= 5 || (bits > 0 && ((acc << (8 - bits)) & 0xff) != 0);
    acc.zeroize();
    if bad_pad {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m payload has non-zero or excess trailing padding bits".to_owned(),
        ));
    }
    Ok(out)
}

fn bech32m_encode_raw(hrp: &str, data_5bit: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
    if hrp.is_empty() || hrp.len() > 83 {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m HRP length must be in 1..=83".to_owned(),
        ));
    }
    if hrp.bytes().any(|b| !(33..=126).contains(&b)) {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m HRP contains non-printable ASCII character".to_owned(),
        ));
    }
    let hrp_lower = hrp.to_ascii_lowercase();
    let total_len = hrp_lower.len() + 1 + data_5bit.len() + BECH32_CHECKSUM_LEN;
    if total_len > BECH32_MAX_LEN {
        return Err(CryptoError::InvalidMetadata(format!(
            "Bech32m encoded length {total_len} exceeds maximum {BECH32_MAX_LEN}"
        )));
    }

    let mut hrp_exp = Zeroizing::new(bech32_hrp_expand(&hrp_lower));
    let mut poly_input = Zeroizing::new(Vec::with_capacity(
        hrp_exp.len() + data_5bit.len() + BECH32_CHECKSUM_LEN,
    ));
    poly_input.extend_from_slice(&hrp_exp);
    for &v in data_5bit {
        if v >= 32 {
            return Err(CryptoError::InvalidMetadata(
                "Bech32m 5-bit symbol out of range".to_owned(),
            ));
        }
        poly_input.push(v);
    }
    poly_input.extend_from_slice(&[0u8; BECH32_CHECKSUM_LEN]);

    let polymod = bech32_polymod(&poly_input) ^ BECH32M_CONST;
    let mut out = Zeroizing::new(String::with_capacity(total_len));
    out.push_str(&hrp_lower);
    out.push('1');
    for &v in data_5bit {
        out.push(char::from(BECH32_CHARSET[usize::from(v)]));
    }
    for i in 0..BECH32_CHECKSUM_LEN {
        let shift = 5 * (BECH32_CHECKSUM_LEN - 1 - i);
        let idx = ((polymod >> shift) & 0x1f) as usize;
        out.push(char::from(BECH32_CHARSET[idx]));
    }
    hrp_exp.zeroize();
    Ok(out)
}

fn bech32m_decode_raw(encoded: &str) -> Result<(String, Zeroizing<Vec<u8>>), CryptoError> {
    if encoded.is_empty() || encoded.len() > BECH32_MAX_LEN {
        return Err(CryptoError::InvalidMetadata(format!(
            "Bech32m string length {} is out of range 1..={BECH32_MAX_LEN}",
            encoded.len()
        )));
    }
    let mut has_lower = false;
    let mut has_upper = false;
    for b in encoded.bytes() {
        if !(33..=126).contains(&b) {
            return Err(CryptoError::InvalidMetadata(
                "Bech32m string contains invalid non-ASCII or control character".to_owned(),
            ));
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m string must not mix uppercase and lowercase characters".to_owned(),
        ));
    }

    let Some(sep_idx) = encoded.rfind('1') else {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m string is missing '1' separator".to_owned(),
        ));
    };
    let hrp_raw = &encoded[..sep_idx];
    let data_part = &encoded[sep_idx + 1..];
    if hrp_raw.is_empty() || hrp_raw.len() > 83 {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m HRP length must be in 1..=83".to_owned(),
        ));
    }
    if data_part.len() < BECH32_CHECKSUM_LEN {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m data part shorter than 6-character checksum".to_owned(),
        ));
    }

    let hrp_lower = hrp_raw.to_ascii_lowercase();
    let mut values = Zeroizing::new(Vec::with_capacity(data_part.len()));
    for b in data_part.bytes() {
        let lower = b.to_ascii_lowercase();
        let Some(v) = bech32_decode_char(lower) else {
            return Err(CryptoError::InvalidMetadata(
                "Bech32m data part contains invalid character".to_owned(),
            ));
        };
        values.push(v);
    }

    let hrp_exp = bech32_hrp_expand(&hrp_lower);
    let mut poly_input = Zeroizing::new(Vec::with_capacity(hrp_exp.len() + values.len()));
    poly_input.extend_from_slice(&hrp_exp);
    poly_input.extend_from_slice(&values);
    if bech32_polymod(&poly_input) != BECH32M_CONST {
        return Err(CryptoError::InvalidMetadata(
            "Bech32m checksum verification failed".to_owned(),
        ));
    }

    let payload_len = values.len() - BECH32_CHECKSUM_LEN;
    values[payload_len..].zeroize();
    values.truncate(payload_len);
    Ok((hrp_lower, values))
}

/// Encodes a 256-bit (`32B`) offline Recovery Key from a swap-pinned [`SecretBuffer`] into a
/// lowercase BIP-0350 Bech32m string (`veilrec1...`, exact 66 ASCII chars) wrapped in
/// [`Zeroizing`], scrubbing stack frames unconditionally before returning.
pub fn encode_recovery_key_bech32m(
    recovery_key: &SecretBuffer,
) -> Result<Zeroizing<String>, CryptoError> {
    let result = recovery_key.with_lock(|bytes| {
        if bytes.len() != RECOVERY_KEY_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: RECOVERY_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let data_5bit = convert_bits_8_to_5_pad(bytes);
        bech32m_encode_raw(RECOVERY_KEY_BECH32M_HRP, &data_5bit)
    });
    scrub_stack_frame();
    result
}

/// Strictly decodes a BIP-0350 Bech32m (`veilrec1...`) offline Recovery Key string directly
/// into a swap-pinned 32-byte [`SecretBuffer`], zeroizing all intermediates and scrubbing
/// stack frames unconditionally on both `Ok` and `Err` paths.
pub fn decode_recovery_key_bech32m(
    encoded: &str,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let result = (|| {
        let (hrp, data_5bit) = bech32m_decode_raw(encoded)?;
        if hrp != RECOVERY_KEY_BECH32M_HRP {
            return Err(CryptoError::InvalidMetadata(format!(
                "unexpected recovery key Bech32m HRP `{hrp}` (expected `{RECOVERY_KEY_BECH32M_HRP}`)"
            )));
        }
        let mut raw_bytes = convert_bits_5_to_8_nopad(&data_5bit)?;
        if raw_bytes.len() != RECOVERY_KEY_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: RECOVERY_KEY_LEN,
                actual: raw_bytes.len(),
            });
        }
        SecretBuffer::from_mut_slice(&mut raw_bytes, policy)
    })();
    scrub_stack_frame();
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use hkdf::Hkdf;

    use super::*;
    use crate::envelope::{HybridClientKeyPair, ML_KEM_768_PUBLIC_KEY_LEN};

    fn make_key(seed_byte: u8) -> Ed25519SigningKey {
        let seed =
            SecretBuffer::with_policy([seed_byte; 32], MemoryLockPolicy::BestEffort).unwrap();
        Ed25519SigningKey::from_secret_buffer(seed).unwrap()
    }

    #[test]
    fn domain_constants_match_adr_005_verbatim() {
        assert_eq!(IDENTITY_SAS_DOMAIN, b"veil-v1-identity-sas\0");
        assert_eq!(IDENTITY_SAS_DOMAIN.len(), 21);
        assert_eq!(DEVICE_PAIRING_SAS_DOMAIN, b"veil-v1-device-pairing-sas\0");
        assert_eq!(DEVICE_PAIRING_SAS_DOMAIN.len(), 27);
        assert_eq!(
            RECOVERY_ROOT_SEED_HKDF_SALT,
            b"veil-v1-recovery-root-seed\0"
        );
        assert_eq!(RECOVERY_ROOT_SEED_HKDF_SALT.len(), 27);
        assert_eq!(RECOVERY_ROOT_SEED_HKDF_SALT[26], 0);
    }

    #[test]
    fn rfc4648_base32_official_vectors_and_sas_8x4() {
        // RFC 4648 §10 unpadded test vectors
        assert_eq!(encode_base32_rfc4648(b""), "");
        assert_eq!(encode_base32_rfc4648(b"f"), "MY");
        assert_eq!(encode_base32_rfc4648(b"fo"), "MZXQ");
        assert_eq!(encode_base32_rfc4648(b"foo"), "MZXW6");
        assert_eq!(encode_base32_rfc4648(b"foob"), "MZXW6YQ");
        assert_eq!(encode_base32_rfc4648(b"fooba"), "MZXW6YTB");
        assert_eq!(encode_base32_rfc4648(b"foobar"), "MZXW6YTBOI");

        let zero_sas = format_sas_8x4(&[0u8; 20]);
        assert_eq!(zero_sas.len(), SAS_FORMATTED_LEN);
        assert_eq!(zero_sas, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA");

        let ff_sas = format_sas_8x4(&[0xffu8; 20]);
        assert_eq!(ff_sas.len(), SAS_FORMATTED_LEN);
        assert_eq!(ff_sas, "7777-7777-7777-7777-7777-7777-7777-7777");
    }

    #[test]
    fn identity_sas_exact_golden_vector_and_validation() {
        let rsk = make_key(0x21);
        let rpk = rsk.verifying_key().unwrap();

        let mut expected_in = Vec::new();
        expected_in.extend_from_slice(b"veil-v1-identity-sas\0");
        expected_in.extend_from_slice(&9u64.to_be_bytes());
        expected_in.extend_from_slice(b"usr_alice");
        expected_in.push(1u8);
        expected_in.extend_from_slice(&32u64.to_be_bytes());
        expected_in.extend_from_slice(rpk.as_bytes());
        let expected_digest: [u8; 32] = Sha256::digest(&expected_in).into();
        let expected_sas = format_sas_8x4(&expected_digest[..20].try_into().unwrap());

        assert_eq!(
            compute_identity_sas_digest("usr_alice", SigningAlgorithm::Ed25519, rpk.as_bytes())
                .unwrap(),
            expected_digest
        );
        let sas =
            compute_identity_sas("usr_alice", SigningAlgorithm::Ed25519, rpk.as_bytes()).unwrap();
        assert_eq!(sas, expected_sas);
        assert_eq!(sas.len(), 39);

        // Changing user_id or key changes SAS
        assert_ne!(
            compute_identity_sas("usr_bob", SigningAlgorithm::Ed25519, rpk.as_bytes()).unwrap(),
            sas
        );
        let rpk2 = make_key(0x22).verifying_key().unwrap();
        assert_ne!(
            compute_identity_sas("usr_alice", SigningAlgorithm::Ed25519, rpk2.as_bytes()).unwrap(),
            sas
        );

        // Reject empty user_id, wrong key length, weak key, and Phase-2 sig_alg
        assert!(compute_identity_sas("", SigningAlgorithm::Ed25519, rpk.as_bytes()).is_err());
        assert!(compute_identity_sas("usr_alice", SigningAlgorithm::Ed25519, &[0u8; 31]).is_err());
        assert!(compute_identity_sas("usr_alice", SigningAlgorithm::Ed25519, &[0u8; 32]).is_err());
        assert!(matches!(
            compute_identity_sas(
                "usr_alice",
                SigningAlgorithm::Ed25519MlDsa65,
                rpk.as_bytes()
            ),
            Err(CryptoError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn device_pairing_digest_and_sas_classical_hybrid_and_constant_time() {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dpk = make_key(0x31).verifying_key().unwrap();
        let pk_x = *kp.public_key().x25519.as_bytes();
        let pk_pq = kp.public_key().ml_kem_768.as_bytes();

        // Hybrid golden vector
        let mut expected_in = Vec::new();
        expected_in.extend_from_slice(b"veil-v1-device-pairing-sas\0");
        expected_in.extend_from_slice(&9u64.to_be_bytes());
        expected_in.extend_from_slice(b"usr_alice");
        expected_in.extend_from_slice(&7u64.to_be_bytes());
        expected_in.extend_from_slice(b"dev_new");
        expected_in.push(2u8);
        expected_in.extend_from_slice(&pk_x);
        expected_in.extend_from_slice(&(ML_KEM_768_PUBLIC_KEY_LEN as u64).to_be_bytes());
        expected_in.extend_from_slice(pk_pq);
        expected_in.extend_from_slice(dpk.as_bytes());
        let expected_digest: [u8; 32] = Sha256::digest(&expected_in).into();

        let actual_digest = compute_device_pairing_digest(
            "usr_alice",
            "dev_new",
            RosterKemAlgorithm::X25519MlKem768,
            &pk_x,
            pk_pq,
            &dpk,
        )
        .unwrap();
        assert_eq!(actual_digest, expected_digest);
        assert!(verify_device_pairing_digest(
            &expected_digest,
            &actual_digest
        ));

        let sas = compute_device_pairing_sas(
            "usr_alice",
            "dev_new",
            RosterKemAlgorithm::X25519MlKem768,
            &pk_x,
            pk_pq,
            &dpk,
        )
        .unwrap();
        assert!(verify_device_pairing_sas(&sas, &actual_digest));
        // Accepts lowercase, spaces, and no hyphens
        assert!(verify_device_pairing_sas(
            &sas.to_ascii_lowercase().replace('-', " "),
            &actual_digest
        ));
        assert!(verify_device_pairing_sas(
            &sas.replace('-', ""),
            &actual_digest
        ));

        // Rejects wrong code, invalid Base32 chars ('0', '1', '8', '9'), wrong length
        assert!(!verify_device_pairing_sas(
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA",
            &actual_digest
        ));
        assert!(!verify_device_pairing_sas(
            "0000-1111-8888-9999-AAAA-AAAA-AAAA-AAAA",
            &actual_digest
        ));
        assert!(!verify_device_pairing_sas("AAAA-AAAA", &actual_digest));

        // Classical X25519 vector works & differs from hybrid
        let cl_digest = compute_device_pairing_digest(
            "usr_alice",
            "dev_new",
            RosterKemAlgorithm::X25519,
            &pk_x,
            &[],
            &dpk,
        )
        .unwrap();
        assert_ne!(cl_digest, actual_digest);

        // Domain separation vs Identity SAS
        let id_digest =
            compute_identity_sas_digest("usr_alice", SigningAlgorithm::Ed25519, dpk.as_bytes())
                .unwrap();
        assert_ne!(id_digest, cl_digest);

        // Rejects mismatched KEM / mlkem key length & non-canonical FIPS 203
        assert!(
            compute_device_pairing_digest(
                "usr_alice",
                "dev_new",
                RosterKemAlgorithm::X25519,
                &pk_x,
                pk_pq,
                &dpk,
            )
            .is_err()
        );
        assert!(
            compute_device_pairing_digest(
                "usr_alice",
                "dev_new",
                RosterKemAlgorithm::X25519MlKem768,
                &pk_x,
                &[0xff; ML_KEM_768_PUBLIC_KEY_LEN],
                &dpk,
            )
            .is_err()
        );
    }

    #[test]
    fn offline_recovery_key_hkdf_golden_vector_and_isolation() {
        let rk_raw = [0x99u8; RECOVERY_KEY_LEN];
        let mut rk = SecretBuffer::with_policy(rk_raw, MemoryLockPolicy::BestEffort).unwrap();

        let mut expected_info = Vec::new();
        expected_info.push(1u8);
        expected_info.extend_from_slice(&9u64.to_be_bytes());
        expected_info.extend_from_slice(b"usr_alice");
        let hk = Hkdf::<Sha256>::new(Some(b"veil-v1-recovery-root-seed\0"), &rk_raw);
        let mut expected_seed = [0u8; ED25519_SEED_LEN];
        hk.expand(&expected_info, &mut expected_seed).unwrap();

        let derived_seed = derive_recovery_root_seed(
            &rk,
            SigningAlgorithm::Ed25519,
            "usr_alice",
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
        assert_eq!(derived_seed.as_slice(), &expected_seed);

        let rsk1 =
            derive_recovery_ed25519_key(&rk, "usr_alice", MemoryLockPolicy::BestEffort).unwrap();
        let rsk2 =
            derive_recovery_ed25519_key(&rk, "usr_alice", MemoryLockPolicy::BestEffort).unwrap();
        assert_eq!(rsk1.verifying_key().unwrap(), rsk2.verifying_key().unwrap());

        // User isolation
        let rsk_bob =
            derive_recovery_ed25519_key(&rk, "usr_bob", MemoryLockPolicy::BestEffort).unwrap();
        assert_ne!(
            rsk1.verifying_key().unwrap(),
            rsk_bob.verifying_key().unwrap()
        );

        // Reject empty user_id & Phase-2 sig_alg
        assert!(
            derive_recovery_root_seed(
                &rk,
                SigningAlgorithm::Ed25519,
                "",
                MemoryLockPolicy::BestEffort
            )
            .is_err()
        );
        assert!(matches!(
            derive_recovery_root_seed(
                &rk,
                SigningAlgorithm::Ed25519MlDsa65,
                "usr_alice",
                MemoryLockPolicy::BestEffort
            ),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        // Reject wrong length & purged recovery key
        let short_rk = SecretBuffer::with_policy([0x11; 16], MemoryLockPolicy::BestEffort).unwrap();
        assert_eq!(
            derive_recovery_root_seed(
                &short_rk,
                SigningAlgorithm::Ed25519,
                "usr_alice",
                MemoryLockPolicy::BestEffort
            ),
            Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 16
            })
        );
        rk.purge();
        assert_eq!(
            derive_recovery_root_seed(
                &rk,
                SigningAlgorithm::Ed25519,
                "usr_alice",
                MemoryLockPolicy::BestEffort
            ),
            Err(CryptoError::SecretPurged)
        );
    }

    #[test]
    fn bip0350_bech32m_official_valid_invalid_and_legacy_rejection_vectors() {
        // All 7 official BIP-0350 valid test vectors
        let valid_vectors = [
            "A1LQFN3A",
            "a1lqfn3a",
            "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
            "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
            "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
            "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
            "?1v759aa",
        ];
        for v in valid_vectors {
            let (hrp, data) = bech32m_decode_raw(v).unwrap();
            let reencoded = bech32m_encode_raw(&hrp, &data).unwrap();
            assert_eq!(reencoded.as_str(), v.to_ascii_lowercase());
        }

        // All 14 official BIP-0350 invalid test vectors
        let invalid_vectors = [
            "\x201xj0phk",
            "\x7f1g6xzxy",
            "\u{80}1vctc34",
            "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
            "qyrz8wqd2c9m",
            "1qyrz8wqd2c9m",
            "y1b0jsk6g",
            "lt1igcx5c0",
            "in1muywd",
            "mm1crxm3i",
            "au1s5cgom",
            "M1VUXWEZ",
            "16plkw9",
            "1p2gdwpf",
        ];
        for v in invalid_vectors {
            assert!(
                bech32m_decode_raw(v).is_err(),
                "expected invalid BIP-0350 vector `{v}` to fail"
            );
        }

        // Legacy BIP-0173 Bech32 strings (polymod == 1, NOT BECH32M_CONST) MUST be rejected
        let legacy_bech32 = [
            "A12UEL5L",
            "a12uel5l",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        ];
        for v in legacy_bech32 {
            assert!(
                bech32m_decode_raw(v).is_err(),
                "expected legacy Bech32 vector `{v}` to be rejected"
            );
        }
    }

    #[test]
    fn recovery_key_bech32m_roundtrip_and_adversarial_rejection() {
        let policy = MemoryLockPolicy::BestEffort;
        for raw in [
            [0x00u8; 32],
            [0xffu8; 32],
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
                0x32, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                0xdd, 0xee, 0xff, 0x42,
            ],
        ] {
            let rk = SecretBuffer::with_policy(raw, policy).unwrap();
            let encoded = encode_recovery_key_bech32m(&rk).unwrap();
            assert_eq!(encoded.len(), RECOVERY_KEY_BECH32M_LEN);
            assert!(encoded.starts_with("veilrec1"));

            let decoded = decode_recovery_key_bech32m(&encoded, policy).unwrap();
            assert_eq!(decoded, rk);

            // Uppercase input accepted
            let upper = encoded.to_ascii_uppercase();
            let decoded_upper = decode_recovery_key_bech32m(&upper, policy).unwrap();
            assert_eq!(decoded_upper, rk);

            // Mixed case rejected
            let mut mixed = encoded.as_str().to_owned();
            mixed.replace_range(0..1, "V");
            assert!(decode_recovery_key_bech32m(&mixed, policy).is_err());

            // Single-char tamper rejected
            let mut tampered = encoded.as_bytes().to_vec();
            tampered[10] = if tampered[10] == b'q' { b'p' } else { b'q' };
            let tampered_str = String::from_utf8(tampered).unwrap();
            assert!(decode_recovery_key_bech32m(&tampered_str, policy).is_err());
        }

        // Wrong HRP with valid Bech32m checksum over 32 bytes -> rejected
        let data_32 = convert_bits_8_to_5_pad(&[0x55u8; 32]);
        let wrong_hrp = bech32m_encode_raw("other", &data_32).unwrap();
        assert!(decode_recovery_key_bech32m(&wrong_hrp, policy).is_err());

        // Wrong byte length (31B and 33B) with valid Bech32m checksum -> rejected
        let data_31 = convert_bits_8_to_5_pad(&[0x55u8; 31]);
        let wrong_31 = bech32m_encode_raw(RECOVERY_KEY_BECH32M_HRP, &data_31).unwrap();
        assert!(decode_recovery_key_bech32m(&wrong_31, policy).is_err());

        let data_33 = convert_bits_8_to_5_pad(&[0x55u8; 33]);
        let wrong_33 = bech32m_encode_raw(RECOVERY_KEY_BECH32M_HRP, &data_33).unwrap();
        assert!(decode_recovery_key_bech32m(&wrong_33, policy).is_err());

        // Non-zero trailing padding bit malleability (valid checksum, bit 0 of 52nd symbol set) -> rejected
        let mut malleable_5bit = convert_bits_8_to_5_pad(&[0x55u8; 32]);
        assert_eq!(malleable_5bit.len(), 52);
        malleable_5bit[51] |= 0x01;
        let malleable_encoded =
            bech32m_encode_raw(RECOVERY_KEY_BECH32M_HRP, &malleable_5bit).unwrap();
        assert!(decode_recovery_key_bech32m(&malleable_encoded, policy).is_err());

        // Purged & wrong-length SecretBuffer -> rejected
        let mut rk = generate_recovery_key(policy).unwrap();
        rk.purge();
        assert_eq!(
            encode_recovery_key_bech32m(&rk),
            Err(CryptoError::SecretPurged)
        );
        let short = SecretBuffer::with_policy([0x11; 31], policy).unwrap();
        assert_eq!(
            encode_recovery_key_bech32m(&short),
            Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 31
            })
        );
    }
}
