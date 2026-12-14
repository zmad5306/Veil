//! RFC 8032 Ed25519 signing and strict verification primitives for Veil (ADR-005).
//!
//! # Security Properties
//! - Pure Rust (`ed25519-dalek` v2 with `zeroize`), zero `unsafe` code.
//! - [`Ed25519SigningKey`] stores its 32-byte RFC 8032 seed exclusively inside a
//!   swap-pinned, core-dump-excluded [`SecretBuffer`] (`Zeroize`, `ZeroizeOnDrop`,
//!   `Purgeable`, redacted `Debug`, intentionally omitting `Clone`, `Serialize`,
//!   and `Display`).
//! - Transient expanded SHA-512 scalars created during key derivation or signing
//!   are zeroized on drop and followed immediately by [`scrub_stack_frame`].
//! - [`Ed25519VerifyingKey`] rejects weak / small-order public keys at construction
//!   and deserialization, and verifies signatures strictly via
//!   `ed25519_dalek::VerifyingKey::verify_strict` (rejecting non-canonical `S >= L`
//!   and cofactor malleability).

use core::fmt;

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::envelope::{
    ML_KEM_768_PUBLIC_KEY_LEN, MlKem768PublicKey, PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
    scrub_stack_frame,
};
use crate::error::CryptoError;
use crate::memory::{MemoryLockPolicy, Purgeable, SecretBuffer};

/// RFC 8032 Ed25519 seed length in bytes (256 bits).
pub const ED25519_SEED_LEN: usize = 32;

/// RFC 8032 Ed25519 compressed verifying (public) key length in bytes (256 bits).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// RFC 8032 Ed25519 signature length in bytes (512 bits).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Phase 1 Ed25519 signing algorithm identifier (ADR-005 §2.2, wire ID `1`).
pub const SIGNING_ALGORITHM_ED25519: &str = "ed25519";

/// Wire identifier for [`SIGNING_ALGORITHM_ED25519`].
pub const SIGNING_ALGORITHM_ED25519_WIRE_ID: u8 = 1;

/// Reserved Phase 2 hybrid post-quantum signing algorithm identifier (ADR-005 §2.2, wire ID `2`).
pub const SIGNING_ALGORITHM_ED25519_MLDSA65: &str = "ed25519-mldsa65";

/// Reserved wire identifier for [`SIGNING_ALGORITHM_ED25519_MLDSA65`].
pub const SIGNING_ALGORITHM_ED25519_MLDSA65_WIRE_ID: u8 = 2;

/// NIST FIPS 204 ML-DSA-65 public key length in bytes (reserved Phase 2, ADR-005 §2.2, §4.1).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;

/// NIST FIPS 204 ML-DSA-65 signature length in bytes (reserved Phase 2, ADR-005 §2.2, §4.1).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3_309;

/// Algorithm-agile signing algorithm wire identifier (ADR-005 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum SigningAlgorithm {
    /// Phase 1 RFC 8032 Ed25519 (`32B` PK, `64B` signature).
    #[default]
    Ed25519 = SIGNING_ALGORITHM_ED25519_WIRE_ID,
    /// Reserved Phase 2 hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 (`+1,952B` PK, `+3,309B` sig).
    Ed25519MlDsa65 = SIGNING_ALGORITHM_ED25519_MLDSA65_WIRE_ID,
}

impl SigningAlgorithm {
    /// Returns the canonical wire-format algorithm identifier (`1` or `2`).
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Returns the canonical ASCII algorithm name (`"ed25519"` or `"ed25519-mldsa65"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => SIGNING_ALGORITHM_ED25519,
            Self::Ed25519MlDsa65 => SIGNING_ALGORITHM_ED25519_MLDSA65,
        }
    }

    /// Parses a [`SigningAlgorithm`] from its canonical wire identifier.
    pub fn from_wire_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            SIGNING_ALGORITHM_ED25519_WIRE_ID => Ok(Self::Ed25519),
            SIGNING_ALGORITHM_ED25519_MLDSA65_WIRE_ID => Ok(Self::Ed25519MlDsa65),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported signing algorithm wire id {other}"
            ))),
        }
    }

    /// Parses a [`SigningAlgorithm`] from its canonical ASCII algorithm name.
    pub fn from_str_name(name: &str) -> Result<Self, CryptoError> {
        match name {
            SIGNING_ALGORITHM_ED25519 => Ok(Self::Ed25519),
            SIGNING_ALGORITHM_ED25519_MLDSA65 => Ok(Self::Ed25519MlDsa65),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported signing algorithm `{other}`"
            ))),
        }
    }

    /// Enforces Phase 1 support fail-closed (rejects reserved Phase 2 `ed25519-mldsa65`).
    pub fn ensure_phase1_supported(self) -> Result<(), CryptoError> {
        match self {
            Self::Ed25519 => Ok(()),
            Self::Ed25519MlDsa65 => Err(CryptoError::UnsupportedFormat(
                "signing algorithm `ed25519-mldsa65` (wire id 2) is reserved for Phase 2"
                    .to_owned(),
            )),
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Device KEM algorithm wire identifier used in signed rosters, WKEK recipient rosters,
/// and Epic `#124` pairing digests (ADR-005 §3.1.3, §3.1.5, §3.2.2, §3.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RosterKemAlgorithm {
    /// Classical X25519 (`32B` X25519 PK, `0B` ML-KEM-768 PK).
    X25519 = 1,
    /// Post-Quantum Hybrid `X25519 + ML-KEM-768` (`32B` X25519 PK + `1,184B` ML-KEM-768 PK).
    X25519MlKem768 = 2,
}

impl RosterKemAlgorithm {
    /// Returns the canonical wire-format algorithm identifier (`1` or `2`).
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Returns the canonical ASCII algorithm name (`"x25519"` or `"x25519-mlkem768"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::X25519MlKem768 => "x25519-mlkem768",
        }
    }

    /// Parses a [`RosterKemAlgorithm`] from its canonical wire identifier.
    pub fn from_wire_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::X25519),
            2 => Ok(Self::X25519MlKem768),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported roster KEM algorithm wire id {other}"
            ))),
        }
    }

    /// Parses a [`RosterKemAlgorithm`] from its canonical ASCII algorithm name.
    pub fn from_str_name(name: &str) -> Result<Self, CryptoError> {
        match name {
            "x25519" => Ok(Self::X25519),
            "x25519-mlkem768" => Ok(Self::X25519MlKem768),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported roster KEM algorithm `{other}`"
            ))),
        }
    }

    /// Returns `true` iff this KEM algorithm provides Post-Quantum Hybrid (`X25519 + ML-KEM-768`) protection.
    #[must_use]
    pub const fn is_post_quantum_hybrid(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }
}

impl fmt::Display for RosterKemAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validates that `pk_mlkem768` matches `kem_alg` fail-closed:
/// - `X25519`: MUST be empty (`0` bytes).
/// - `X25519MlKem768`: MUST be exact `1,184` bytes passing FIPS 203 §7.2 canonical validation.
pub(crate) fn validate_kem_mlkem_key(
    kem_alg: RosterKemAlgorithm,
    pk_mlkem768: &[u8],
) -> Result<(), CryptoError> {
    match kem_alg {
        RosterKemAlgorithm::X25519 => {
            if !pk_mlkem768.is_empty() {
                return Err(CryptoError::InvalidPublicKey(format!(
                    "classical X25519 device must have 0-byte ML-KEM-768 public key, got {} bytes",
                    pk_mlkem768.len()
                )));
            }
            Ok(())
        }
        RosterKemAlgorithm::X25519MlKem768 => {
            if pk_mlkem768.len() != ML_KEM_768_PUBLIC_KEY_LEN {
                return Err(CryptoError::InvalidPublicKey(format!(
                    "hybrid X25519+ML-KEM-768 device requires {ML_KEM_768_PUBLIC_KEY_LEN}-byte ML-KEM-768 public key, got {} bytes",
                    pk_mlkem768.len()
                )));
            }
            let _ = MlKem768PublicKey::try_from_slice(pk_mlkem768)?;
            Ok(())
        }
    }
}

/// Verbatim domain separator for per-request HTTP `DPoP` transcripts (ADR-005 §2.3, §3.3.1).
pub const HTTP_DPOP_SIGNING_DOMAIN: &[u8] = b"veil-v1-http-dpop\n";

/// Verbatim domain separator for `POST /v1/devices/enroll` self-PoP transcripts (ADR-005 §2.3, §3.3.3).
pub const DEVICE_SELF_POP_SIGNING_DOMAIN: &[u8] = b"veil-v1-device-self-pop\0";

/// Byte offset of the 32-byte Ed25519 `DPoP` seed inside Keystore v3's 128-byte packed `SecretBuffer`.
pub const PACKED_V3_ED25519_SEED_OFFSET: usize = 96;

/// Returns `true` iff the compressed Edwards Y coordinate satisfies RFC 8032 §5.1.3
/// canonicality (`y < p = 2^255 - 19`, where `y` is encoded in little-endian across
/// `bytes[0..32]` with the sign bit in bit 7 of `bytes[31]`).
///
/// `ed25519-dalek` v2.2's `VerifyingKey::from_bytes` follows ZIP-215 (`y mod p`) and
/// accepts 20 non-canonical encodings with `y >= 2^255 - 19`; checking `y < p` explicitly
/// prevents ZIP-215 / RFC 8032 divergence and canonical byte-identity ambiguity.
const fn is_canonical_ed25519_y(bytes: &[u8; ED25519_PUBLIC_KEY_LEN]) -> bool {
    if (bytes[31] & 0x7f) != 0x7f {
        return true;
    }
    let mut i = 1;
    while i < 31 {
        if bytes[i] != 0xff {
            return true;
        }
        i += 1;
    }
    bytes[0] < 0xed
}

/// Validated RFC 8032 Ed25519 verifying (public) key (exact 32 bytes).
///
/// Construction and deserialization reject malformed encodings, non-canonical curve points
/// (including `y >= 2^255 - 19`), and small-order / weak keys (`is_weak()`). Signature
/// verification exclusively enforces strict RFC 8032 / cofactorless canonical checks via
/// `verify_strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519VerifyingKey([u8; ED25519_PUBLIC_KEY_LEN]);

impl Ed25519VerifyingKey {
    /// Validates and wraps a 32-byte Ed25519 verifying key, rejecting non-canonical
    /// encodings (`y >= 2^255 - 19`) and small-order / weak public keys fail-closed.
    pub fn try_from_bytes(bytes: [u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        if !is_canonical_ed25519_y(&bytes) {
            return Err(CryptoError::InvalidPublicKey(
                "Ed25519 verifying key has non-canonical y >= 2^255 - 19 encoding".to_owned(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&bytes).map_err(|err| {
            CryptoError::InvalidPublicKey(format!("invalid Ed25519 verifying key: {err}"))
        })?;
        if vk.is_weak() {
            return Err(CryptoError::InvalidPublicKey(
                "Ed25519 verifying key is a weak / small-order point".to_owned(),
            ));
        }
        Ok(Self(bytes))
    }

    /// Parses and validates an [`Ed25519VerifyingKey`] from a byte slice.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; ED25519_PUBLIC_KEY_LEN] = slice.try_into().map_err(|_| {
            CryptoError::InvalidPublicKey(format!(
                "expected {ED25519_PUBLIC_KEY_LEN}-byte Ed25519 verifying key, got {} bytes",
                slice.len()
            ))
        })?;
        Self::try_from_bytes(arr)
    }

    /// Returns the raw 32-byte compressed Ed25519 public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Strictly verifies `signature` over `message` using `VerifyingKey::verify_strict`.
    ///
    /// Rejects non-canonical `y >= 2^255 - 19` and small-order public keys, non-canonical
    /// `S >= L` scalars, tampered messages, and tampered signatures fail-closed.
    pub fn verify_strict(
        &self,
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), CryptoError> {
        if !is_canonical_ed25519_y(&self.0) {
            return Err(CryptoError::InvalidPublicKey(
                "Ed25519 verifying key has non-canonical y >= 2^255 - 19 encoding".to_owned(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|err| {
            CryptoError::InvalidPublicKey(format!("invalid Ed25519 verifying key: {err}"))
        })?;
        if vk.is_weak() {
            return Err(CryptoError::InvalidPublicKey(
                "Ed25519 verifying key is a weak / small-order point".to_owned(),
            ));
        }
        let r_bytes: [u8; 32] = signature.as_bytes()[..32].try_into().map_err(|_| {
            CryptoError::InvalidSignature("Ed25519 signature R component length invalid".to_owned())
        })?;
        if !is_canonical_ed25519_y(&r_bytes) {
            return Err(CryptoError::InvalidSignature(
                "Ed25519 signature R component has non-canonical y >= 2^255 - 19 encoding"
                    .to_owned(),
            ));
        }
        let sig = ed25519_dalek::Signature::from_bytes(signature.as_bytes());
        vk.verify_strict(message, &sig).map_err(|err| {
            CryptoError::InvalidSignature(format!("Ed25519 strict verification failed: {err}"))
        })
    }
}

impl Serialize for Ed25519VerifyingKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Ed25519VerifyingKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VerifyingKeyVisitor;

        impl<'de> Visitor<'de> for VerifyingKeyVisitor {
            type Value = Ed25519VerifyingKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a {ED25519_PUBLIC_KEY_LEN}-byte Ed25519 verifying key")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ed25519VerifyingKey::try_from_slice(v).map_err(E::custom)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = [0u8; ED25519_PUBLIC_KEY_LEN];
                for (idx, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::invalid_length(ED25519_PUBLIC_KEY_LEN + 1, &self));
                }
                Ed25519VerifyingKey::try_from_bytes(bytes).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_bytes(VerifyingKeyVisitor)
    }
}

/// Raw 64-byte RFC 8032 Ed25519 signature (`R || S`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519Signature([u8; ED25519_SIGNATURE_LEN]);

impl Ed25519Signature {
    /// Wraps a 64-byte Ed25519 signature array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ED25519_SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses an [`Ed25519Signature`] from a byte slice, rejecting non-64-byte inputs.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; ED25519_SIGNATURE_LEN] = slice.try_into().map_err(|_| {
            CryptoError::InvalidSignature(format!(
                "expected {ED25519_SIGNATURE_LEN}-byte Ed25519 signature, got {} bytes",
                slice.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// Returns the raw 64-byte Ed25519 signature bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ED25519_SIGNATURE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ed25519Signature(len={}, prefix={}..)",
            ED25519_SIGNATURE_LEN,
            hex::encode(&self.0[..4])
        )
    }
}

impl Serialize for Ed25519Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Ed25519Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SignatureVisitor;

        impl<'de> Visitor<'de> for SignatureVisitor {
            type Value = Ed25519Signature;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a {ED25519_SIGNATURE_LEN}-byte Ed25519 signature")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ed25519Signature::try_from_slice(v).map_err(E::custom)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = [0u8; ED25519_SIGNATURE_LEN];
                for (idx, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::invalid_length(ED25519_SIGNATURE_LEN + 1, &self));
                }
                Ok(Ed25519Signature::from_bytes(bytes))
            }
        }

        deserializer.deserialize_bytes(SignatureVisitor)
    }
}

/// Ed25519 private signing key storing its 32-byte RFC 8032 seed inside a swap-pinned
/// [`SecretBuffer`].
///
/// Intentionally omits `Clone`, `Serialize`, and `Display` so signing seeds cannot be
/// accidentally copied onto unpinned heap memory or logged. Transient SHA-512 expanded
/// scalars created during signing or public-key derivation are zeroized on drop and
/// scrubbed from the stack via [`scrub_stack_frame`].
pub struct Ed25519SigningKey {
    seed: SecretBuffer,
}

impl Ed25519SigningKey {
    /// Generates a fresh 32-byte Ed25519 signing seed via `OsRng` inside pinned memory.
    pub fn generate(policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let mut seed = SecretBuffer::zeroed(ED25519_SEED_LEN, policy)?;
        OsRng.fill_bytes(seed.as_mut_slice());
        Ok(Self { seed })
    }

    /// Wraps an existing 32-byte [`SecretBuffer`] as an [`Ed25519SigningKey`].
    pub fn from_secret_buffer(seed: SecretBuffer) -> Result<Self, CryptoError> {
        let _ = seed.try_as_array::<ED25519_SEED_LEN>()?;
        Ok(Self { seed })
    }

    /// Derives the corresponding [`Ed25519VerifyingKey`] transiently on the stack and
    /// scrubs the transient stack frame immediately before returning.
    pub fn verifying_key(&self) -> Result<Ed25519VerifyingKey, CryptoError> {
        let seed_arr = self.seed.try_as_array::<ED25519_SEED_LEN>()?;
        ed25519_verifying_key_from_seed(seed_arr)
    }

    /// Produces a deterministic RFC 8032 Ed25519 signature over `message`, immediately
    /// zeroizing the expanded signing key and scrubbing the transient stack frame.
    pub fn sign(&self, message: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        let seed_arr = self.seed.try_as_array::<ED25519_SEED_LEN>()?;
        ed25519_sign_with_seed(seed_arr, message)
    }

    /// Executes `f` with scoped read-only access to the underlying 32-byte RFC 8032 seed
    /// inside its swap-pinned [`SecretBuffer`], returning [`CryptoError::SecretPurged`]
    /// without invoking `f` if purged and scrubbing the transient stack frame before returning.
    pub fn with_seed_lock<T, F>(&self, f: F) -> Result<T, CryptoError>
    where
        F: FnOnce(&[u8; ED25519_SEED_LEN]) -> Result<T, CryptoError>,
    {
        self.seed.with_lock(|slice| {
            let arr: &[u8; ED25519_SEED_LEN] =
                slice
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength {
                        expected: ED25519_SEED_LEN,
                        actual: slice.len(),
                    })?;
            f(arr)
        })
    }

    /// Returns a read-only reference to the underlying 32-byte swap-pinned [`SecretBuffer`].
    #[must_use]
    pub const fn seed_buffer(&self) -> &SecretBuffer {
        &self.seed
    }

    /// Returns the page-rounded physical allocation size in bytes (`0` when purged).
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.seed.allocated_bytes()
    }

    /// Returns `true` if the backing seed page is pinned in physical RAM.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.seed.is_locked()
    }

    /// Returns the [`MemoryLockPolicy`] governing this signing key.
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.seed.policy()
    }

    /// Returns `true` if the signing key has been explicitly purged.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.seed.is_purged()
    }

    /// Immediately overwrites and unlocks the signing seed's backing pages.
    pub fn purge(&mut self) {
        self.seed.purge();
    }
}

impl Zeroize for Ed25519SigningKey {
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for Ed25519SigningKey {}

impl Purgeable for Ed25519SigningKey {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl ConstantTimeEq for Ed25519SigningKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.seed.ct_eq(&other.seed)
    }
}

impl PartialEq for Ed25519SigningKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Ed25519SigningKey {}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ed25519SigningKey([REDACTED; locked={}, purged={}])",
            self.is_locked(),
            self.is_purged()
        )
    }
}

/// Derives an [`Ed25519VerifyingKey`] from a 32-byte seed slice (such as Keystore v3's
/// `[96..128]` slice inside a single 128-byte [`SecretBuffer`]) without allocating any
/// additional heap or pinned pages, zeroizing the transient `SigningKey` and scrubbing
/// the active stack frame immediately before returning.
#[inline(never)]
pub fn ed25519_verifying_key_from_seed(
    seed: &[u8; ED25519_SEED_LEN],
) -> Result<Ed25519VerifyingKey, CryptoError> {
    let pk_bytes = {
        let signing_key = SigningKey::from_bytes(seed);
        let bytes = signing_key.verifying_key().to_bytes();
        drop(signing_key);
        bytes
    };
    scrub_stack_frame();
    Ed25519VerifyingKey::try_from_bytes(pk_bytes)
}

/// Signs `message` using a 32-byte Ed25519 seed slice (such as Keystore v3's `[96..128]`
/// slice inside a single 128-byte [`SecretBuffer`]) without allocating any additional
/// pinned pages, zeroizing the transient `SigningKey` and scrubbing the active stack
/// frame immediately before returning.
#[inline(never)]
pub fn ed25519_sign_with_seed(
    seed: &[u8; ED25519_SEED_LEN],
    message: &[u8],
) -> Result<Ed25519Signature, CryptoError> {
    let sig_bytes = {
        let signing_key = SigningKey::from_bytes(seed);
        let sig = signing_key.sign(message);
        drop(signing_key);
        sig.to_bytes()
    };
    scrub_stack_frame();
    Ok(Ed25519Signature::from_bytes(sig_bytes))
}

/// Derives the [`Ed25519VerifyingKey`] directly from slice `[96..128]` of a packed
/// 128-byte Keystore v3 [`SecretBuffer`] without splitting or copying secret pages.
pub fn ed25519_verifying_key_from_packed_v3(
    packed_secret: &SecretBuffer,
) -> Result<Ed25519VerifyingKey, CryptoError> {
    let slice = packed_secret.try_as_slice()?;
    if slice.len() != PACKED_V3_KEYSTORE_PLAINTEXT_LEN {
        return Err(CryptoError::InvalidKeyLength {
            expected: PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
            actual: slice.len(),
        });
    }
    let seed: &[u8; ED25519_SEED_LEN] = slice
        [PACKED_V3_ED25519_SEED_OFFSET..PACKED_V3_ED25519_SEED_OFFSET + ED25519_SEED_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength {
            expected: ED25519_SEED_LEN,
            actual: slice.len().saturating_sub(PACKED_V3_ED25519_SEED_OFFSET),
        })?;
    ed25519_verifying_key_from_seed(seed)
}

/// Signs `message` directly using slice `[96..128]` of a packed 128-byte Keystore v3
/// [`SecretBuffer`] without splitting or copying secret pages.
pub fn ed25519_sign_with_packed_v3(
    packed_secret: &SecretBuffer,
    message: &[u8],
) -> Result<Ed25519Signature, CryptoError> {
    let slice = packed_secret.try_as_slice()?;
    if slice.len() != PACKED_V3_KEYSTORE_PLAINTEXT_LEN {
        return Err(CryptoError::InvalidKeyLength {
            expected: PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
            actual: slice.len(),
        });
    }
    let seed: &[u8; ED25519_SEED_LEN] = slice
        [PACKED_V3_ED25519_SEED_OFFSET..PACKED_V3_ED25519_SEED_OFFSET + ED25519_SEED_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength {
            expected: ED25519_SEED_LEN,
            actual: slice.len().saturating_sub(PACKED_V3_ED25519_SEED_OFFSET),
        })?;
    ed25519_sign_with_seed(seed, message)
}

/// Computes the raw 32-byte SHA-256 digest of `data`.
#[must_use]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes the 64-character lowercase hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex_lower(data: &[u8]) -> String {
    hex::encode(sha256_digest(data))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::memory::PurgeRegistry;

    #[test]
    fn rfc8032_test_vector_1_empty_message() {
        // RFC 8032 §7.1 TEST 1
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let expected_pk =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let expected_sig = hex::decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();

        let buf = SecretBuffer::with_policy(&seed, MemoryLockPolicy::BestEffort).unwrap();
        let sk = Ed25519SigningKey::from_secret_buffer(buf).unwrap();
        let vk = sk.verifying_key().unwrap();
        assert_eq!(vk.as_bytes().as_slice(), expected_pk.as_slice());

        let sig = sk.sign(b"").unwrap();
        assert_eq!(sig.as_bytes().as_slice(), expected_sig.as_slice());
        assert!(vk.verify_strict(b"", &sig).is_ok());
    }

    #[test]
    fn rfc8032_test_vector_2_single_byte() {
        // RFC 8032 §7.1 TEST 2
        let seed = hex::decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
            .unwrap();
        let expected_pk =
            hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .unwrap();
        let expected_sig = hex::decode(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();

        let buf = SecretBuffer::with_policy(&seed, MemoryLockPolicy::BestEffort).unwrap();
        let sk = Ed25519SigningKey::from_secret_buffer(buf).unwrap();
        let vk = sk.verifying_key().unwrap();
        assert_eq!(vk.as_bytes().as_slice(), expected_pk.as_slice());

        let sig = sk.sign(&[0x72]).unwrap();
        assert_eq!(sig.as_bytes().as_slice(), expected_sig.as_slice());
        assert!(vk.verify_strict(&[0x72], &sig).is_ok());
    }

    #[test]
    fn rfc8032_test_vector_3_two_bytes() {
        // RFC 8032 §7.1 TEST 3
        let seed = hex::decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
            .unwrap();
        let expected_pk =
            hex::decode("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
                .unwrap();
        let expected_sig = hex::decode(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .unwrap();

        let buf = SecretBuffer::with_policy(&seed, MemoryLockPolicy::BestEffort).unwrap();
        let sk = Ed25519SigningKey::from_secret_buffer(buf).unwrap();
        let vk = sk.verifying_key().unwrap();
        assert_eq!(vk.as_bytes().as_slice(), expected_pk.as_slice());

        let sig = sk.sign(&[0xaf, 0x82]).unwrap();
        assert_eq!(sig.as_bytes().as_slice(), expected_sig.as_slice());
        assert!(vk.verify_strict(&[0xaf, 0x82], &sig).is_ok());
    }

    #[test]
    fn verify_strict_rejects_tampered_message_and_signature() {
        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vk = sk.verifying_key().unwrap();
        let msg = b"veil-v1-http-dpop\nPOST\n/v1/keys/rotate";
        let sig = sk.sign(msg).unwrap();

        assert!(vk.verify_strict(msg, &sig).is_ok());

        // Single-bit message tamper must fail.
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(matches!(
            vk.verify_strict(&bad_msg, &sig),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Single-bit signature tamper must fail.
        let mut bad_sig_bytes = *sig.as_bytes();
        bad_sig_bytes[63] ^= 0x01;
        let bad_sig = Ed25519Signature::from_bytes(bad_sig_bytes);
        assert!(matches!(
            vk.verify_strict(msg, &bad_sig),
            Err(CryptoError::InvalidSignature(_))
        ));
    }

    #[test]
    fn verify_strict_rejects_malleable_non_canonical_s_ge_l() {
        // Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
        const L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];

        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vk = sk.verifying_key().unwrap();
        let msg = b"veil-strict-malleability-check";
        let sig = sk.sign(msg).unwrap();
        assert!(vk.verify_strict(msg, &sig).is_ok());

        // Construct S' = S + L (mod 2^256), which is algebraically congruent mod L
        // but violates RFC 8032 canonical S < L.
        let mut malleable = *sig.as_bytes();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(malleable[32 + i]) + u16::from(L_LE[i]) + carry;
            #[allow(clippy::cast_possible_truncation)]
            {
                malleable[32 + i] = (sum & 0xff) as u8;
            }
            carry = sum >> 8;
        }
        let malleable_sig = Ed25519Signature::from_bytes(malleable);
        assert!(matches!(
            vk.verify_strict(msg, &malleable_sig),
            Err(CryptoError::InvalidSignature(_))
        ));
    }

    #[test]
    fn verifying_key_rejects_all_small_order_weak_and_non_canonical_y_points() {
        // All 8 canonical small-order / torsion points on Ed25519 (order 1, 2, 4, 4, 8, 8, 8, 8)
        // plus negative-zero encodings (`x = 0, sign = 1`).
        let weak_points: [&str; 10] = [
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
        ];

        let dummy_sig = Ed25519Signature::from_bytes([0u8; ED25519_SIGNATURE_LEN]);
        for hex_pt in weak_points {
            let raw = hex::decode(hex_pt).unwrap();
            let arr: [u8; ED25519_PUBLIC_KEY_LEN] = raw.as_slice().try_into().unwrap();
            let err = Ed25519VerifyingKey::try_from_slice(&raw).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidPublicKey(_)),
                "expected InvalidPublicKey for weak point {hex_pt}, got {err:?}"
            );
            assert!(matches!(
                Ed25519VerifyingKey::try_from_bytes(arr),
                Err(CryptoError::InvalidPublicKey(_))
            ));
            let json_bytes = serde_json::to_string(&raw).unwrap();
            assert!(
                serde_json::from_str::<Ed25519VerifyingKey>(&json_bytes).is_err(),
                "expected serde_json deserialization to reject weak point {hex_pt}"
            );
            assert!(matches!(
                Ed25519VerifyingKey(arr).verify_strict(b"msg", &dummy_sig),
                Err(CryptoError::InvalidPublicKey(_))
            ));
        }

        // All 38 non-canonical y >= p = 2^255 - 19 encodings (y = p + 0..=18, sign = 0/1),
        // explicitly covering the 20 encodings accepted by ZIP-215 (`f0ff...ff7f`, `ffff...ffff`, etc.).
        for sign in [0x7fu8, 0xffu8] {
            for low_byte in 0xedu8..=0xffu8 {
                let mut non_canon = [0xffu8; ED25519_PUBLIC_KEY_LEN];
                non_canon[0] = low_byte;
                non_canon[31] = sign;
                assert!(
                    !is_canonical_ed25519_y(&non_canon),
                    "expected is_canonical_ed25519_y false for {}",
                    hex::encode(non_canon)
                );
                assert!(
                    matches!(
                        Ed25519VerifyingKey::try_from_bytes(non_canon),
                        Err(CryptoError::InvalidPublicKey(_))
                    ),
                    "expected try_from_bytes to reject non-canonical {}",
                    hex::encode(non_canon)
                );
                assert!(matches!(
                    Ed25519VerifyingKey::try_from_slice(&non_canon),
                    Err(CryptoError::InvalidPublicKey(_))
                ));
                let json_bytes = serde_json::to_string(&non_canon.to_vec()).unwrap();
                assert!(
                    serde_json::from_str::<Ed25519VerifyingKey>(&json_bytes).is_err(),
                    "expected serde_json deserialization to reject non-canonical {}",
                    hex::encode(non_canon)
                );
                assert!(matches!(
                    Ed25519VerifyingKey(non_canon).verify_strict(b"msg", &dummy_sig),
                    Err(CryptoError::InvalidPublicKey(_))
                ));
            }
        }

        // Explicit counterexamples from ZIP-215 audit (`y = p + 3` sign=0 and `y = p + 18` sign=1).
        for hex_nc in [
            "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ] {
            let raw = hex::decode(hex_nc).unwrap();
            assert!(matches!(
                Ed25519VerifyingKey::try_from_slice(&raw),
                Err(CryptoError::InvalidPublicKey(_))
            ));
        }

        // Valid canonical verifying key round-trips cleanly through serde_json.
        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vk = sk.verifying_key().unwrap();
        let encoded = serde_json::to_string(&vk).unwrap();
        let decoded: Ed25519VerifyingKey = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, vk);
    }

    #[test]
    fn signing_key_debug_redacts_seed_and_purge_fails_closed() {
        let mut seed = [0xA5u8; ED25519_SEED_LEN];
        let buf = SecretBuffer::from_mut_slice(&mut seed, MemoryLockPolicy::BestEffort).unwrap();
        let sk = Ed25519SigningKey::from_secret_buffer(buf).unwrap();

        let dbg_str = format!("{sk:?}");
        assert!(dbg_str.contains("REDACTED"));
        assert!(!dbg_str.contains("a5a5"));
        assert!(!dbg_str.contains("165"));

        let registry = PurgeRegistry::new();
        let handle = registry.register_secret(sk);
        assert!(!handle.is_purged());
        let _sig = handle.with_lock(|k| k.sign(b"live")).unwrap();

        let report = registry.on_file_close();
        assert_eq!(report.purged_targets, 1);
        assert!(handle.is_purged());

        assert_eq!(
            handle.with_lock(|k| k.sign(b"after-purge")),
            Err(CryptoError::SecretPurged)
        );
        assert_eq!(
            handle.with_lock(|k| k.verifying_key()),
            Err(CryptoError::SecretPurged)
        );
    }

    #[test]
    fn domain_separator_constants_match_adr_005_verbatim() {
        assert_eq!(HTTP_DPOP_SIGNING_DOMAIN, b"veil-v1-http-dpop\n");
        assert_eq!(HTTP_DPOP_SIGNING_DOMAIN.len(), 18);
        assert_eq!(DEVICE_SELF_POP_SIGNING_DOMAIN, b"veil-v1-device-self-pop\0");
        assert_eq!(DEVICE_SELF_POP_SIGNING_DOMAIN.len(), 24);
        assert_eq!(SIGNING_ALGORITHM_ED25519, "ed25519");
        assert_eq!(SIGNING_ALGORITHM_ED25519_MLDSA65, "ed25519-mldsa65");
        assert_eq!(
            sha256_hex_lower(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn verify_strict_rejects_non_canonical_signature_r_component() {
        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vk = sk.verifying_key().unwrap();
        let valid_sig = sk.sign(b"canonical-r-check").unwrap();

        // Construct a signature whose R component encodes y = 2^255 - 19 (non-canonical).
        let mut non_canonical_sig_bytes = *valid_sig.as_bytes();
        non_canonical_sig_bytes[0] = 0xed;
        for byte in &mut non_canonical_sig_bytes[1..31] {
            *byte = 0xff;
        }
        non_canonical_sig_bytes[31] = 0x7f;

        let err = vk
            .verify_strict(
                b"canonical-r-check",
                &Ed25519Signature::from_bytes(non_canonical_sig_bytes),
            )
            .unwrap_err();
        assert!(
            matches!(err, CryptoError::InvalidSignature(ref msg) if msg.contains("non-canonical")),
            "expected non-canonical R rejection, got {err:?}"
        );
    }

    #[test]
    fn signing_and_roster_kem_algorithm_wire_conversions_and_seed_helpers() {
        assert_eq!(SigningAlgorithm::Ed25519.wire_id(), 1);
        assert_eq!(SigningAlgorithm::Ed25519.as_str(), "ed25519");
        assert_eq!(
            SigningAlgorithm::from_wire_id(1).unwrap(),
            SigningAlgorithm::Ed25519
        );
        assert_eq!(
            SigningAlgorithm::from_str_name("ed25519").unwrap(),
            SigningAlgorithm::Ed25519
        );
        assert!(SigningAlgorithm::Ed25519.ensure_phase1_supported().is_ok());

        assert_eq!(SigningAlgorithm::Ed25519MlDsa65.wire_id(), 2);
        assert_eq!(SigningAlgorithm::Ed25519MlDsa65.as_str(), "ed25519-mldsa65");
        assert_eq!(
            SigningAlgorithm::from_wire_id(2).unwrap(),
            SigningAlgorithm::Ed25519MlDsa65
        );
        assert_eq!(
            SigningAlgorithm::from_str_name("ed25519-mldsa65").unwrap(),
            SigningAlgorithm::Ed25519MlDsa65
        );
        assert!(matches!(
            SigningAlgorithm::Ed25519MlDsa65.ensure_phase1_supported(),
            Err(CryptoError::UnsupportedFormat(_))
        ));
        assert!(SigningAlgorithm::from_wire_id(0).is_err());
        assert!(SigningAlgorithm::from_wire_id(3).is_err());
        assert!(SigningAlgorithm::from_str_name("rsa").is_err());

        assert_eq!(RosterKemAlgorithm::X25519.wire_id(), 1);
        assert_eq!(RosterKemAlgorithm::X25519.as_str(), "x25519");
        assert!(!RosterKemAlgorithm::X25519.is_post_quantum_hybrid());
        assert_eq!(RosterKemAlgorithm::X25519MlKem768.wire_id(), 2);
        assert_eq!(
            RosterKemAlgorithm::X25519MlKem768.as_str(),
            "x25519-mlkem768"
        );
        assert!(RosterKemAlgorithm::X25519MlKem768.is_post_quantum_hybrid());
        assert_eq!(
            RosterKemAlgorithm::from_wire_id(1).unwrap(),
            RosterKemAlgorithm::X25519
        );
        assert_eq!(
            RosterKemAlgorithm::from_wire_id(2).unwrap(),
            RosterKemAlgorithm::X25519MlKem768
        );
        assert_eq!(
            RosterKemAlgorithm::from_str_name("x25519").unwrap(),
            RosterKemAlgorithm::X25519
        );
        assert_eq!(
            RosterKemAlgorithm::from_str_name("x25519-mlkem768").unwrap(),
            RosterKemAlgorithm::X25519MlKem768
        );
        assert!(RosterKemAlgorithm::from_wire_id(99).is_err());
        assert!(RosterKemAlgorithm::from_str_name("kyber").is_err());

        let policy = MemoryLockPolicy::BestEffort;
        let single_page = SecretBuffer::zeroed(1, policy).unwrap().allocated_bytes();
        let mut rsk = Ed25519SigningKey::generate(policy).unwrap();
        assert_eq!(rsk.allocated_bytes(), single_page);
        assert_eq!(rsk.seed_buffer().len(), ED25519_SEED_LEN);

        let locked_vk = rsk.with_seed_lock(ed25519_verifying_key_from_seed).unwrap();
        assert_eq!(locked_vk, rsk.verifying_key().unwrap());

        rsk.purge();
        assert_eq!(rsk.allocated_bytes(), 0);
        let mut called = false;
        let err = rsk.with_seed_lock(|_| {
            called = true;
            Ok(())
        });
        assert_eq!(err, Err(CryptoError::SecretPurged));
        assert!(!called);
    }
}
