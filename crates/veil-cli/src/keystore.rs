//! Encrypted local device keystore (v3 Hybrid PQ + Ed25519 `DPoP` signing key, plus
//! backward-compatible v2 Hybrid `X25519 + ML-KEM-768` and v1 classical `X25519`) backed by
//! Argon2id (`derive_master_key`) and AEAD (`encrypt_bytes` / `decrypt_bytes`) over swap-pinned
//! [`SecretBuffer`]s.
//!
//! # Zero-Knowledge & Memory-Hygiene Invariants
//! - Client private scalars (32-byte X25519), FIPS 203 ML-KEM-768 64-byte `(d || z)` seeds, and
//!   RFC 8032 Ed25519 32-byte `DPoP` seeds are generated and manipulated strictly inside
//!   swap-pinned [`SecretBuffer`] pages via `veil-crypto`.
//! - Keystore v3 packs all 128 bytes (`[0..32]` X25519 || `[32..96]` ML-KEM-768 || `[96..128]`
//!   Ed25519) into a **single** [`SecretBuffer`] (**1 pinned OS page steady-state**), moved
//!   zero-copy from AEAD decryption directly into [`HybridSignedDeviceKeypair`].
//! - Only public keys (32-byte X25519, 1,184-byte ML-KEM-768, and 32-byte Ed25519 `DPK_d`) are
//!   ever transmitted to the Orchestration Server.
//! - Private key material is NEVER written to disk in plaintext; it is sealed with AES-256-GCM
//!   under an Argon2id key derived from the user's passphrase, with domain-separated AAD binding
//!   format version, `user_id`, `device_id`, algorithms, and all public keys.
//! - All secret buffers are registered with a [`PurgeRegistry`] and scrubbed before returning.

use core::fmt;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use veil_core::{
    DEVICE_KEY_ALGORITHM_X25519, DEVICE_KEY_ALGORITHM_X25519_MLKEM768, DeviceId,
    DeviceKeyAlgorithm, UserId,
};
use veil_crypto::{
    CipherSuite, ClientKeyPair, CryptoError, Ed25519Signature, Ed25519VerifyingKey,
    FileKeyEnvelope, HybridClientKeyPair, HybridPublicKey, KdfParams, ML_KEM_768_SEED_LEN,
    MemoryLockPolicy, MlKem768PublicKey, MlKem768SecretSeed, PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
    PayloadKey, PurgeRegistry, Purgeable, SIGNING_ALGORITHM_ED25519, SecretBuffer,
    SharedSecretHandle, SignedBlobFreshnessCommitment, UnsignedBlobFreshnessCommitment,
    UnsignedWkekEpochCommitment, WkekEpochCommitment, WorkspaceKeyEnvelope, X25519_PUBLIC_KEY_LEN,
    X25519_SECRET_KEY_LEN, X25519PublicKey, X25519SecretKey, decrypt_bytes_with_policy,
    derive_hybrid_public_key_from_packed_v3, derive_master_key, ed25519_sign_with_packed_v3,
    ed25519_verifying_key_from_packed_v3, encrypt_bytes_pinned, generate_symmetric_key,
    inspect_header, sign_blob_freshness_commitment_with_packed_v3,
    sign_wkek_epoch_commitment_with_packed_v3,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CliError;
use crate::secret::SecretText;
use crate::session::write_secure_file_atomic;

/// Legacy classical X25519 on-disk encrypted device keystore schema version.
pub const KEYSTORE_FORMAT_VERSION_V1: u16 = 1;

/// Legacy Post-Quantum Hybrid `X25519 + ML-KEM-768` on-disk encrypted device keystore schema version.
pub const KEYSTORE_FORMAT_VERSION_V2: u16 = 2;

/// Post-Quantum Hybrid `X25519 + ML-KEM-768` + Ed25519 `DPoP` signing on-disk encrypted device
/// keystore schema version (ADR-005 §3.1.2, single 128-byte [`SecretBuffer`]).
pub const KEYSTORE_FORMAT_VERSION_V3: u16 = 3;

/// Current default on-disk encrypted device keystore schema version (`v3` hybrid PQ + Ed25519 `DPoP`).
pub const KEYSTORE_FORMAT_VERSION: u16 = KEYSTORE_FORMAT_VERSION_V3;

/// Salt length in bytes (256 bits) for per-device Argon2id keystore encryption.
pub const KEYSTORE_SALT_LEN: usize = 32;

/// Canonical non-secret cryptographic posture label for a hybrid PQ device (v2/v3).
pub const CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768: &str = "pq_hybrid_x25519_mlkem768";

/// Canonical non-secret cryptographic posture label for a v1 legacy classical X25519 device.
pub const CRYPTO_POSTURE_CLASSICAL_X25519: &str = "classical_x25519";

/// Total plaintext length sealed inside a v2 hybrid keystore (`32B X25519 || 64B ML-KEM-768 seed`).
const HYBRID_KEYSTORE_PLAINTEXT_LEN: usize = X25519_SECRET_KEY_LEN + ML_KEM_768_SEED_LEN;

/// Total plaintext length sealed inside a v3 hybrid + Ed25519 `DPoP` keystore
/// (`32B X25519 || 64B ML-KEM-768 seed || 32B Ed25519 seed = 128B`).
const HYBRID_SIGNED_KEYSTORE_PLAINTEXT_LEN: usize = PACKED_V3_KEYSTORE_PLAINTEXT_LEN;

/// Unlocked v3 device keypair storing all 128 bytes of secret material
/// (`[0..32]` X25519 scalar || `[32..96]` ML-KEM-768 `(d || z)` seed || `[96..128]` Ed25519
/// `DPoP` seed) inside a **single** swap-pinned [`SecretBuffer`] (**1 OS page steady-state**).
///
/// Intentionally omits `Clone` and `Serialize`, redacts all secrets in `Debug`, and zeroizes
/// its pinned buffer on drop or [`Purgeable::purge`].
pub struct HybridSignedDeviceKeypair {
    secret: SecretBuffer,
    public_key: HybridPublicKey,
    signing_public_key: Ed25519VerifyingKey,
}

impl HybridSignedDeviceKeypair {
    /// Wraps a 128-byte packed [`SecretBuffer`] zero-copy into a [`HybridSignedDeviceKeypair`],
    /// transiently deriving and caching all three public keys (`X25519`, `ML-KEM-768`, `Ed25519`)
    /// while scrubbing stack frames immediately.
    pub fn from_packed_secret_buffer(secret: SecretBuffer) -> Result<Self, CliError> {
        let len = secret.try_as_slice()?.len();
        if len != HYBRID_SIGNED_KEYSTORE_PLAINTEXT_LEN {
            return Err(CliError::Config(format!(
                "decrypted v3 hybrid signed keystore length mismatch: expected {HYBRID_SIGNED_KEYSTORE_PLAINTEXT_LEN}, got {len}"
            )));
        }
        let public_key = derive_hybrid_public_key_from_packed_v3(&secret)?;
        let signing_public_key = ed25519_verifying_key_from_packed_v3(&secret)?;
        Ok(Self {
            secret,
            public_key,
            signing_public_key,
        })
    }

    /// Returns the cached [`HybridPublicKey`] (`X25519` + `ML-KEM-768`).
    #[must_use]
    pub const fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    /// Returns the cached 32-byte [`X25519PublicKey`].
    #[must_use]
    pub const fn x25519_public_key(&self) -> &X25519PublicKey {
        &self.public_key.x25519
    }

    /// Returns the cached 32-byte Ed25519 `DPoP` verifying key (`DPK_d`).
    #[must_use]
    pub const fn ed25519_verifying_key(&self) -> &Ed25519VerifyingKey {
        &self.signing_public_key
    }

    /// Signs `message` with the device's Ed25519 `DPoP` signing key (`DSK_d`) directly from
    /// `[96..128]` of the single packed [`SecretBuffer`], scrubbing transient stack frames
    /// immediately and allocating zero additional pinned pages.
    pub fn sign_ed25519(&self, message: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        ed25519_sign_with_packed_v3(&self.secret, message)
    }

    /// Validates and signs an [`UnsignedWkekEpochCommitment`] directly from `[96..128]` of the
    /// packed 128-byte v3 [`SecretBuffer`] (`DSK_signer`), allocating zero extra pinned pages.
    pub fn sign_wkek_epoch_commitment(
        &self,
        unsigned: UnsignedWkekEpochCommitment,
    ) -> Result<WkekEpochCommitment, CryptoError> {
        if unsigned.signer_roster_seq == 0 || unsigned.signer_device_id.is_none() {
            return Err(CryptoError::EnvelopeValidationFailed(
                "device-signed WkekEpochCommitment requires signer_roster_seq >= 1 and signer_device_id"
                    .to_owned(),
            ));
        }
        sign_wkek_epoch_commitment_with_packed_v3(unsigned, &self.secret)
    }

    /// Validates and signs an [`UnsignedBlobFreshnessCommitment`] directly from `[96..128]` of the
    /// packed 128-byte v3 [`SecretBuffer`] (`DSK_d`), scrubbing transient stack frames and
    /// allocating zero extra pinned OS pages (ADR-005 §3.5.1).
    pub fn sign_blob_freshness_commitment(
        &self,
        unsigned: UnsignedBlobFreshnessCommitment,
    ) -> Result<SignedBlobFreshnessCommitment, CryptoError> {
        sign_blob_freshness_commitment_with_packed_v3(unsigned, &self.secret)
    }

    /// Returns a read-only reference to the single 128-byte packed [`SecretBuffer`].
    #[must_use]
    pub const fn packed_secret(&self) -> &SecretBuffer {
        &self.secret
    }

    /// Returns the exact number of OS-allocated bytes occupied by the single packed [`SecretBuffer`].
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.secret.allocated_bytes()
    }

    /// Returns `true` if the underlying private key page is OS-locked against swap.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.secret.is_locked()
    }

    /// Returns the [`MemoryLockPolicy`] used to allocate this keypair.
    #[must_use]
    pub fn policy(&self) -> MemoryLockPolicy {
        self.secret.policy()
    }

    /// Returns `true` if the underlying 128-byte secret buffer has been purged.
    #[must_use]
    pub fn is_purged(&self) -> bool {
        self.secret.is_purged()
    }

    /// Immediately scrubs all 128 bytes of private key material in place.
    pub fn purge(&mut self) {
        self.secret.purge();
    }
}

impl Zeroize for HybridSignedDeviceKeypair {
    fn zeroize(&mut self) {
        self.purge();
    }
}

impl Drop for HybridSignedDeviceKeypair {
    fn drop(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for HybridSignedDeviceKeypair {}

impl Purgeable for HybridSignedDeviceKeypair {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl fmt::Debug for HybridSignedDeviceKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignedDeviceKeypair")
            .field("algorithm", &DEVICE_KEY_ALGORITHM_X25519_MLKEM768)
            .field("signing_algorithm", &SIGNING_ALGORITHM_ED25519)
            .field("is_locked", &self.secret.is_locked())
            .field("is_purged", &self.secret.is_purged())
            .field("secret_material", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Unlocked in-memory device keypair supporting v3 Post-Quantum Hybrid + Ed25519 `DPoP`
/// signing (`X25519 + ML-KEM-768 + Ed25519` in 1 pinned OS page), legacy v2 Post-Quantum Hybrid
/// (`X25519 + ML-KEM-768`), and legacy v1 classical (`X25519`) keystores.
///
/// Intentionally does NOT implement `Serialize` or `Clone`, redacts all secret
/// material in `Debug`, and zeroizes all pinned buffers on drop or [`Purgeable::purge`].
pub enum UnlockedDeviceKeypair {
    /// Legacy v1 classical X25519 device keypair.
    Classical(ClientKeyPair),
    /// Legacy Post-Quantum Hybrid v2 `X25519 + ML-KEM-768` device keypair (no `DPoP` signing key).
    Hybrid(Box<HybridClientKeyPair>),
    /// Post-Quantum Hybrid v3 `X25519 + ML-KEM-768` + Ed25519 `DPoP` signing device keypair
    /// stored in a single 128-byte [`SecretBuffer`] (1 pinned OS page steady-state).
    HybridSigned(Box<HybridSignedDeviceKeypair>),
}

impl UnlockedDeviceKeypair {
    /// Returns the standalone [`X25519SecretKey`] when unlocked from a v1 or v2 keystore.
    ///
    /// Returns `None` for v3 [`Self::HybridSigned`] keypairs, which keep all 128 secret bytes in
    /// one pinned [`SecretBuffer`] and unwrap via [`Self::unwrap_file_envelope`] /
    /// [`Self::unwrap_workspace_envelope`].
    #[must_use]
    pub fn x25519_secret_key(&self) -> Option<&X25519SecretKey> {
        match self {
            Self::Classical(kp) => Some(kp.secret_key()),
            Self::Hybrid(kp) => Some(kp.x25519_secret_key()),
            Self::HybridSigned(_) => None,
        }
    }

    /// Returns the 32-byte X25519 public key component.
    #[must_use]
    pub fn x25519_public_key(&self) -> &X25519PublicKey {
        match self {
            Self::Classical(kp) => kp.public_key(),
            Self::Hybrid(kp) => &kp.public_key().x25519,
            Self::HybridSigned(kp) => kp.x25519_public_key(),
        }
    }

    /// Returns the underlying v2 [`HybridClientKeyPair`] if this device unlocked a v2 keystore.
    #[must_use]
    pub fn hybrid_keypair(&self) -> Option<&HybridClientKeyPair> {
        match self {
            Self::Classical(_) | Self::HybridSigned(_) => None,
            Self::Hybrid(kp) => Some(kp.as_ref()),
        }
    }

    /// Returns the underlying v3 [`HybridSignedDeviceKeypair`] if this device unlocked a v3 keystore.
    #[must_use]
    pub fn hybrid_signed_keypair(&self) -> Option<&HybridSignedDeviceKeypair> {
        match self {
            Self::HybridSigned(kp) => Some(kp.as_ref()),
            Self::Classical(_) | Self::Hybrid(_) => None,
        }
    }

    /// Returns the [`HybridPublicKey`] if this device is PQ-hybrid capable (v2 or v3).
    #[must_use]
    pub fn hybrid_public_key(&self) -> Option<&HybridPublicKey> {
        match self {
            Self::Classical(_) => None,
            Self::Hybrid(kp) => Some(kp.public_key()),
            Self::HybridSigned(kp) => Some(kp.public_key()),
        }
    }

    /// Returns `true` if this unlocked device keypair supports Post-Quantum Hybrid
    /// `X25519 + ML-KEM-768` (v2 or v3).
    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_) | Self::HybridSigned(_))
    }

    /// Returns `true` if this unlocked device keypair carries a v3 Ed25519 `DPoP` signing key.
    #[must_use]
    pub const fn has_signing_key(&self) -> bool {
        matches!(self, Self::HybridSigned(_))
    }

    /// Returns the 32-byte Ed25519 `DPoP` verifying key (`DPK_d`) if unlocked from a v3 keystore.
    #[must_use]
    pub fn ed25519_verifying_key(&self) -> Option<&Ed25519VerifyingKey> {
        match self {
            Self::HybridSigned(kp) => Some(kp.ed25519_verifying_key()),
            Self::Classical(_) | Self::Hybrid(_) => None,
        }
    }

    /// Signs `message` using the device's v3 Ed25519 `DPoP` signing key (`DSK_d`).
    ///
    /// Fails closed with [`CryptoError::InvalidSignature`] if called on a legacy v1/v2 keystore,
    /// or [`CryptoError::SecretPurged`] if the v3 keypair has been purged.
    pub fn sign_ed25519(&self, message: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        match self {
            Self::HybridSigned(kp) => kp.sign_ed25519(message),
            Self::Classical(_) | Self::Hybrid(_) => Err(CryptoError::InvalidSignature(
                "legacy v1/v2 device keystore does not contain an Ed25519 DPoP signing key"
                    .to_owned(),
            )),
        }
    }

    /// Validates and signs an [`UnsignedWkekEpochCommitment`] with this device's v3 Ed25519
    /// signing key (`DSK_signer`), allocating zero extra pinned pages.
    pub fn sign_wkek_epoch_commitment(
        &self,
        unsigned: UnsignedWkekEpochCommitment,
    ) -> Result<WkekEpochCommitment, CryptoError> {
        match self {
            Self::HybridSigned(kp) => kp.sign_wkek_epoch_commitment(unsigned),
            Self::Classical(_) | Self::Hybrid(_) => Err(CryptoError::InvalidSignature(
                "legacy v1/v2 device keystore does not contain an Ed25519 signing key for WKEK commitments"
                    .to_owned(),
            )),
        }
    }

    /// Validates and signs an [`UnsignedBlobFreshnessCommitment`] with this device's v3 Ed25519
    /// signing key (`DSK_d`), allocating zero extra pinned pages and failing closed on legacy
    /// v1/v2 keystores without Ed25519 signing keys.
    pub fn sign_blob_freshness_commitment(
        &self,
        unsigned: UnsignedBlobFreshnessCommitment,
    ) -> Result<SignedBlobFreshnessCommitment, CliError> {
        match self {
            Self::HybridSigned(kp) => Ok(kp.sign_blob_freshness_commitment(unsigned)?),
            Self::Classical(_) | Self::Hybrid(_) => Err(CliError::Crypto(
                CryptoError::InvalidSignature(
                    "legacy v1/v2 device keystore does not contain an Ed25519 signing key for blob freshness commitments"
                        .to_owned(),
                ),
            )),
        }
    }

    /// Unwraps a [`FileKeyEnvelope`] (hybrid or classical) dispatching seamlessly across
    /// v1 [`Self::Classical`], v2 [`Self::Hybrid`], and v3 [`Self::HybridSigned`] (using
    /// zero-extra-page packed v3 unwrap helpers).
    #[allow(clippy::too_many_arguments)]
    pub fn unwrap_file_envelope(
        &self,
        envelope: &FileKeyEnvelope,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
        expected_key_version: u32,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CliError> {
        if expected_key_version == 0 {
            return Err(CliError::Crypto(CryptoError::EnvelopeValidationFailed(
                "expected file_key_version must be >= 1".to_owned(),
            )));
        }
        if envelope.file_key_version != expected_key_version {
            return Err(CliError::Crypto(CryptoError::EnvelopeValidationFailed(
                format!(
                    "file_key_version mismatch: expected {expected_key_version}, envelope contained {}",
                    envelope.file_key_version
                ),
            )));
        }
        if envelope.wrapped_key.algorithm.is_hybrid() {
            match self {
                Self::Hybrid(kp) => Ok(envelope.unwrap_hybrid_expected(
                    kp,
                    expected_workspace_id,
                    expected_resource_id,
                    expected_device_id,
                    expected_key_version,
                    policy,
                )?),
                Self::HybridSigned(kp) => Ok(envelope.unwrap_hybrid_expected_from_packed_v3(
                    kp.packed_secret(),
                    expected_workspace_id,
                    expected_resource_id,
                    expected_device_id,
                    expected_key_version,
                    policy,
                )?),
                Self::Classical(_) => Err(CliError::CapabilityDenied(format!(
                    "device `{expected_device_id}` unlocked a legacy classical v1 keystore and cannot unwrap Post-Quantum Hybrid envelope `{}`",
                    envelope.wrapped_key.algorithm
                ))),
            }
        } else {
            match self {
                Self::Classical(kp) => Ok(envelope.unwrap(
                    kp.secret_key(),
                    expected_workspace_id,
                    expected_resource_id,
                    expected_device_id,
                    policy,
                )?),
                Self::Hybrid(kp) => Ok(envelope.unwrap(
                    kp.x25519_secret_key(),
                    expected_workspace_id,
                    expected_resource_id,
                    expected_device_id,
                    policy,
                )?),
                Self::HybridSigned(kp) => Ok(envelope.unwrap_from_packed_v3(
                    kp.packed_secret(),
                    expected_workspace_id,
                    expected_resource_id,
                    expected_device_id,
                    policy,
                )?),
            }
        }
    }

    /// Unwraps a [`WorkspaceKeyEnvelope`] (hybrid or classical) dispatching seamlessly across
    /// v1 [`Self::Classical`], v2 [`Self::Hybrid`], and v3 [`Self::HybridSigned`] (using
    /// zero-extra-page packed v3 unwrap helpers).
    pub fn unwrap_workspace_envelope(
        &self,
        envelope: &WorkspaceKeyEnvelope,
        expected_workspace_id: &str,
        expected_device_id: &str,
        expected_key_version: u32,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CliError> {
        if expected_key_version == 0 {
            return Err(CliError::Crypto(CryptoError::EnvelopeValidationFailed(
                "expected workspace_key_version must be >= 1".to_owned(),
            )));
        }
        if envelope.workspace_key_version != expected_key_version {
            return Err(CliError::Crypto(CryptoError::EnvelopeValidationFailed(
                format!(
                    "workspace_key_version mismatch: expected {expected_key_version}, envelope contained {}",
                    envelope.workspace_key_version
                ),
            )));
        }
        if envelope.wrapped_key.algorithm.is_hybrid() {
            match self {
                Self::Hybrid(kp) => Ok(envelope.unwrap_hybrid_expected(
                    kp,
                    expected_workspace_id,
                    expected_device_id,
                    expected_key_version,
                    policy,
                )?),
                Self::HybridSigned(kp) => Ok(envelope.unwrap_hybrid_expected_from_packed_v3(
                    kp.packed_secret(),
                    expected_workspace_id,
                    expected_device_id,
                    expected_key_version,
                    policy,
                )?),
                Self::Classical(_) => Err(CliError::CapabilityDenied(format!(
                    "device `{expected_device_id}` unlocked a legacy classical v1 keystore and cannot unwrap Post-Quantum Hybrid envelope `{}`",
                    envelope.wrapped_key.algorithm
                ))),
            }
        } else {
            match self {
                Self::Classical(kp) => Ok(envelope.unwrap(
                    kp.secret_key(),
                    expected_workspace_id,
                    expected_device_id,
                    policy,
                )?),
                Self::Hybrid(kp) => Ok(envelope.unwrap(
                    kp.x25519_secret_key(),
                    expected_workspace_id,
                    expected_device_id,
                    policy,
                )?),
                Self::HybridSigned(kp) => Ok(envelope.unwrap_from_packed_v3(
                    kp.packed_secret(),
                    expected_workspace_id,
                    expected_device_id,
                    policy,
                )?),
            }
        }
    }

    /// Returns the canonical [`DeviceKeyAlgorithm`] for this keypair.
    #[must_use]
    pub const fn algorithm(&self) -> DeviceKeyAlgorithm {
        match self {
            Self::Classical(_) => DeviceKeyAlgorithm::X25519,
            Self::Hybrid(_) | Self::HybridSigned(_) => DeviceKeyAlgorithm::X25519MlKem768,
        }
    }

    /// Returns the canonical non-secret cryptographic posture identifier for UI/status reporting.
    #[must_use]
    pub const fn crypto_posture(&self) -> &'static str {
        match self {
            Self::Classical(_) => CRYPTO_POSTURE_CLASSICAL_X25519,
            Self::Hybrid(_) | Self::HybridSigned(_) => CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768,
        }
    }

    /// Returns `true` if the underlying private key pages are OS-locked against swap.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        match self {
            Self::Classical(kp) => kp.is_locked(),
            Self::Hybrid(kp) => kp.is_locked(),
            Self::HybridSigned(kp) => kp.is_locked(),
        }
    }

    /// Returns the [`MemoryLockPolicy`] used to allocate this keypair.
    #[must_use]
    pub fn policy(&self) -> MemoryLockPolicy {
        match self {
            Self::Classical(kp) => kp.policy(),
            Self::Hybrid(kp) => kp.policy(),
            Self::HybridSigned(kp) => kp.policy(),
        }
    }

    /// Returns `true` if the underlying secret material has been purged.
    #[must_use]
    pub fn is_purged(&self) -> bool {
        match self {
            Self::Classical(kp) => kp.is_purged(),
            Self::Hybrid(kp) => kp.is_purged(),
            Self::HybridSigned(kp) => kp.is_purged(),
        }
    }

    /// Immediately scrubs all private key material in place.
    pub fn purge(&mut self) {
        match self {
            Self::Classical(kp) => kp.purge(),
            Self::Hybrid(kp) => kp.purge(),
            Self::HybridSigned(kp) => kp.purge(),
        }
    }
}

impl Zeroize for UnlockedDeviceKeypair {
    fn zeroize(&mut self) {
        self.purge();
    }
}

impl Drop for UnlockedDeviceKeypair {
    fn drop(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for UnlockedDeviceKeypair {}

impl Purgeable for UnlockedDeviceKeypair {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl fmt::Debug for UnlockedDeviceKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Classical(kp) => f
                .debug_struct("UnlockedDeviceKeypair::Classical")
                .field("algorithm", &DEVICE_KEY_ALGORITHM_X25519)
                .field("is_purged", &kp.is_purged())
                .field("secret_material", &"[REDACTED]")
                .finish(),
            Self::Hybrid(kp) => f
                .debug_struct("UnlockedDeviceKeypair::Hybrid")
                .field("algorithm", &DEVICE_KEY_ALGORITHM_X25519_MLKEM768)
                .field("is_purged", &kp.is_purged())
                .field("secret_material", &"[REDACTED]")
                .finish(),
            Self::HybridSigned(kp) => f
                .debug_struct("UnlockedDeviceKeypair::HybridSigned")
                .field("algorithm", &DEVICE_KEY_ALGORITHM_X25519_MLKEM768)
                .field("signing_algorithm", &SIGNING_ALGORITHM_ED25519)
                .field("is_purged", &kp.is_purged())
                .field("secret_material", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Argon2id parameters and salt persisted alongside the encrypted private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoreKdfMetadata {
    /// KDF algorithm identifier (`"argon2id"`).
    pub algorithm: String,
    /// Standard Base64-encoded random salt (>= 16 bytes; 32 bytes by default).
    pub salt_b64: String,
    /// Memory cost in KiB.
    pub memory_cost_kib: u32,
    /// Iteration count (`t_cost`).
    pub time_cost: u32,
    /// Parallelism lanes (`p_cost`).
    pub parallelism: u32,
}

/// Encrypted-at-rest local device keystore persisted at
/// `<config-dir>/devices/<device-id>.keystore.json` with `0o600` permissions.
///
/// Supports:
/// - `format_version == 3` (`algorithm == "x25519-mlkem768"`, `signing_algorithm == Some("ed25519")`):
///   seals 128 bytes (`32B X25519 scalar || 64B ML-KEM-768 (d || z) seed || 32B Ed25519 DPoP seed`)
///   inside a single swap-pinned [`SecretBuffer`] (1 OS page steady-state).
/// - `format_version == 2` (`algorithm == "x25519-mlkem768"`): legacy PQ hybrid keystore sealing
///   96 bytes (`32B X25519 scalar || 64B ML-KEM-768 seed`) with no signing key.
/// - `format_version == 1` (`algorithm == "x25519"`): legacy classical keystore sealing 32 bytes
///   (`32B X25519 scalar`) with no ML-KEM or signing key.
///
/// Contains strictly public metadata, KDF parameters, and AEAD ciphertext —
/// NEVER raw private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedDeviceKeystore {
    /// Schema format version (`KEYSTORE_FORMAT_VERSION_V1`, `V2`, or `V3`).
    pub format_version: u16,
    /// Owning Veil account identifier bound into AEAD AAD.
    pub user_id: String,
    /// Validated Veil device identifier bound into AEAD AAD.
    pub device_id: String,
    /// Asymmetric KEM algorithm identifier (`"x25519-mlkem768"` for v2/v3, `"x25519"` for v1).
    pub algorithm: String,
    /// Standard Base64-encoded 32-byte X25519 public key (safe for server enrollment).
    pub public_key_b64: String,
    /// Standard Base64-encoded 1,184-byte FIPS 203 ML-KEM-768 encapsulation key
    /// (present iff `format_version` is `2` or `3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_mlkem768_b64: Option<String>,
    /// Device signing algorithm identifier (`Some("ed25519")` iff `format_version == 3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_algorithm: Option<String>,
    /// Standard Base64-encoded 32-byte Ed25519 `DPoP` verifying key (`DPK_d`, present iff `format_version == 3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_signing_b64: Option<String>,
    /// Argon2id KDF parameters and random salt protecting the encrypted private key.
    pub kdf: KeystoreKdfMetadata,
    /// AEAD cipher suite protecting `encrypted_private_key_b64`.
    pub cipher_suite: CipherSuite,
    /// Standard Base64-encoded `veil-crypto` AEAD stream sealing the private key material.
    pub encrypted_private_key_b64: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

impl EncryptedDeviceKeystore {
    /// Generates a fresh Post-Quantum Hybrid `X25519 + ML-KEM-768` + Ed25519 `DPoP` signing
    /// device keypair (`version: 3`) strictly inside a **single** 128-byte swap-pinned
    /// [`SecretBuffer`] (`32B X25519 scalar || 64B ML-KEM-768 (d || z) seed || 32B Ed25519 seed`),
    /// seals it under Argon2id + AES-256-GCM with v3 AAD, immediately purges all in-memory
    /// secrets, and returns the encrypted keystore.
    pub fn generate_and_seal(
        user_id: &UserId,
        device_id: &DeviceId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        let (ks, unlocked_handle) = Self::generate_and_seal_v3_with_unlocked(
            user_id, device_id, passphrase, kdf_params, registry,
        )?;
        unlocked_handle.purge_now();
        Ok(ks)
    }

    /// Generates and seals a v3 device keystore (`X25519 + ML-KEM-768 + Ed25519`) inside a
    /// **single** 128-byte [`SecretBuffer`] (zero secret copies), returning both the sealed
    /// keystore and a [`SharedSecretHandle`] to the unlocked [`UnlockedDeviceKeypair::HybridSigned`]
    /// registered in `registry` so `device::enroll` can sign `device_self_pop_sig_b64` and
    /// immediately purge the handle before awaiting network I/O.
    pub fn generate_and_seal_v3_with_unlocked(
        user_id: &UserId,
        device_id: &DeviceId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        registry: &PurgeRegistry,
    ) -> Result<(Self, SharedSecretHandle<UnlockedDeviceKeypair>), CliError> {
        if passphrase.is_empty() {
            return Err(CliError::InvalidInput(
                "keystore passphrase must not be empty".to_owned(),
            ));
        }

        // Allocate the single 128-byte v3 secret buffer directly inside swap-pinned memory:
        // [0..32]   = X25519 secret scalar
        // [32..96]  = FIPS 203 ML-KEM-768 (d || z) seed
        // [96..128] = RFC 8032 Ed25519 DPoP signing seed
        let mut combined_buf = SecretBuffer::zeroed(
            HYBRID_SIGNED_KEYSTORE_PLAINTEXT_LEN,
            MemoryLockPolicy::BestEffort,
        )?;
        OsRng.fill_bytes(combined_buf.as_mut_slice());

        // Move `combined_buf` zero-copy into `HybridSignedDeviceKeypair` (1 OS page steady-state).
        let keypair = HybridSignedDeviceKeypair::from_packed_secret_buffer(combined_buf)?;
        let public_key_b64 = BASE64_STANDARD.encode(keypair.x25519_public_key().as_bytes());
        let public_key_mlkem768_b64 =
            BASE64_STANDARD.encode(keypair.public_key().ml_kem_768.as_bytes());
        let public_key_signing_b64 =
            BASE64_STANDARD.encode(keypair.ed25519_verifying_key().as_bytes());

        let unlocked_handle =
            registry.register_secret(UnlockedDeviceKeypair::HybridSigned(Box::new(keypair)));

        let mut salt = [0u8; KEYSTORE_SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let wrapping_secret = match derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            MemoryLockPolicy::BestEffort,
        ) {
            Ok(secret) => secret,
            Err(err) => {
                unlocked_handle.purge_now();
                return Err(err.into());
            }
        };
        let wrapping_key = match PayloadKey::from_secret_buffer(wrapping_secret) {
            Ok(key) => key,
            Err(err) => {
                unlocked_handle.purge_now();
                return Err(err.into());
            }
        };
        let wrapping_key_handle = registry.register_secret(wrapping_key);

        let aad = keystore_v3_aad(
            user_id.as_str(),
            device_id.as_str(),
            DEVICE_KEY_ALGORITHM_X25519_MLKEM768,
            &public_key_b64,
            &public_key_mlkem768_b64,
            SIGNING_ALGORITHM_ED25519,
            &public_key_signing_b64,
        );

        let ciphertext_res: Result<Vec<u8>, CliError> = unlocked_handle.with_lock(|unlocked| {
            let packed = unlocked
                .hybrid_signed_keypair()
                .ok_or_else(|| {
                    CliError::Config("internal error: expected HybridSigned keypair".to_owned())
                })?
                .packed_secret();
            let secret_bytes = packed.try_as_slice()?;
            Ok(wrapping_key_handle.with_lock(|key| {
                encrypt_bytes_pinned(CipherSuite::Aes256Gcm, key, aad.as_bytes(), secret_bytes)
            })?)
        });

        // Always scrub the Argon2id wrapping key immediately after sealing.
        wrapping_key_handle.purge_now();

        let ciphertext = match ciphertext_res {
            Ok(ct) => ct,
            Err(err) => {
                unlocked_handle.purge_now();
                return Err(err);
            }
        };

        let ks = Self {
            format_version: KEYSTORE_FORMAT_VERSION_V3,
            user_id: user_id.as_str().to_owned(),
            device_id: device_id.as_str().to_owned(),
            algorithm: DEVICE_KEY_ALGORITHM_X25519_MLKEM768.to_owned(),
            public_key_b64,
            public_key_mlkem768_b64: Some(public_key_mlkem768_b64),
            signing_algorithm: Some(SIGNING_ALGORITHM_ED25519.to_owned()),
            public_key_signing_b64: Some(public_key_signing_b64),
            kdf: KeystoreKdfMetadata {
                algorithm: "argon2id".to_owned(),
                salt_b64: BASE64_STANDARD.encode(salt),
                memory_cost_kib: kdf_params.memory_cost_kib(),
                time_cost: kdf_params.time_cost(),
                parallelism: kdf_params.parallelism(),
            },
            cipher_suite: CipherSuite::Aes256Gcm,
            encrypted_private_key_b64: BASE64_STANDARD.encode(ciphertext),
            created_at: Utc::now(),
        };
        Ok((ks, unlocked_handle))
    }

    /// Generates a legacy Post-Quantum Hybrid `X25519 + ML-KEM-768` device keystore (`version: 2`,
    /// without an Ed25519 `DPoP` signing key) strictly for backward-compatibility and rolling
    /// upgrade testing.
    #[allow(clippy::too_many_lines)]
    pub fn generate_and_seal_v2(
        user_id: &UserId,
        device_id: &DeviceId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        if passphrase.is_empty() {
            return Err(CliError::InvalidInput(
                "keystore passphrase must not be empty".to_owned(),
            ));
        }

        // Allocate the 96-byte hybrid secret buffer directly inside swap-pinned memory:
        // [0..32]  = X25519 secret scalar
        // [32..96] = FIPS 203 ML-KEM-768 (d || z) seed
        let mut combined_buf =
            SecretBuffer::zeroed(HYBRID_KEYSTORE_PLAINTEXT_LEN, MemoryLockPolicy::BestEffort)?;
        OsRng.fill_bytes(combined_buf.as_mut_slice());
        let combined_handle = registry.register_secret(combined_buf);

        let keypair = combined_handle.with_lock(|buf| -> Result<HybridClientKeyPair, CliError> {
            let raw = buf.try_as_slice()?;
            let x25519_buf = SecretBuffer::with_policy(
                &raw[..X25519_SECRET_KEY_LEN],
                MemoryLockPolicy::BestEffort,
            )?;
            let mlkem_buf = SecretBuffer::with_policy(
                &raw[X25519_SECRET_KEY_LEN..],
                MemoryLockPolicy::BestEffort,
            )?;
            let x25519_sk = X25519SecretKey::from_secret_buffer(x25519_buf)?;
            let mlkem_seed = MlKem768SecretSeed::from_secret_buffer(mlkem_buf)?;
            Ok(HybridClientKeyPair::from_secret_keys(
                x25519_sk, mlkem_seed,
            )?)
        });
        let keypair = match keypair {
            Ok(kp) => kp,
            Err(err) => {
                combined_handle.purge_now();
                return Err(err);
            }
        };
        let keypair_handle = registry.register_secret(keypair);

        let (public_key_b64, public_key_mlkem768_b64) = keypair_handle.with_lock(|kp| {
            let pk = kp.public_key();
            (
                BASE64_STANDARD.encode(pk.x25519.as_bytes()),
                BASE64_STANDARD.encode(pk.ml_kem_768.as_bytes()),
            )
        });

        let mut salt = [0u8; KEYSTORE_SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let wrapping_secret = match derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            MemoryLockPolicy::BestEffort,
        ) {
            Ok(secret) => secret,
            Err(err) => {
                combined_handle.purge_now();
                keypair_handle.purge_now();
                return Err(err.into());
            }
        };
        let wrapping_key = match PayloadKey::from_secret_buffer(wrapping_secret) {
            Ok(key) => key,
            Err(err) => {
                combined_handle.purge_now();
                keypair_handle.purge_now();
                return Err(err.into());
            }
        };
        let wrapping_key_handle = registry.register_secret(wrapping_key);

        let aad = keystore_v2_aad(
            user_id.as_str(),
            device_id.as_str(),
            DEVICE_KEY_ALGORITHM_X25519_MLKEM768,
            &public_key_b64,
            &public_key_mlkem768_b64,
        );

        let ciphertext_res = combined_handle.with_lock(|secret_material| {
            let secret_bytes = secret_material.try_as_slice()?;
            wrapping_key_handle.with_lock(|key| {
                encrypt_bytes_pinned(CipherSuite::Aes256Gcm, key, aad.as_bytes(), secret_bytes)
            })
        });

        // Scrub all private key and wrapping key pages immediately after sealing.
        combined_handle.purge_now();
        keypair_handle.purge_now();
        wrapping_key_handle.purge_now();

        let ciphertext = ciphertext_res?;

        Ok(Self {
            format_version: KEYSTORE_FORMAT_VERSION_V2,
            user_id: user_id.as_str().to_owned(),
            device_id: device_id.as_str().to_owned(),
            algorithm: DEVICE_KEY_ALGORITHM_X25519_MLKEM768.to_owned(),
            public_key_b64,
            public_key_mlkem768_b64: Some(public_key_mlkem768_b64),
            signing_algorithm: None,
            public_key_signing_b64: None,
            kdf: KeystoreKdfMetadata {
                algorithm: "argon2id".to_owned(),
                salt_b64: BASE64_STANDARD.encode(salt),
                memory_cost_kib: kdf_params.memory_cost_kib(),
                time_cost: kdf_params.time_cost(),
                parallelism: kdf_params.parallelism(),
            },
            cipher_suite: CipherSuite::Aes256Gcm,
            encrypted_private_key_b64: BASE64_STANDARD.encode(ciphertext),
            created_at: Utc::now(),
        })
    }

    /// Generates a legacy classical X25519 device keystore (`version: 1`) strictly for
    /// backward-compatibility and legacy interoperability testing (`veil device enroll --classical-only`).
    pub fn generate_and_seal_classical(
        user_id: &UserId,
        device_id: &DeviceId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        if passphrase.is_empty() {
            return Err(CliError::InvalidInput(
                "keystore passphrase must not be empty".to_owned(),
            ));
        }

        // Generate the 32-byte X25519 secret scalar directly inside swap-pinned memory.
        let scalar_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
        let keypair_scalar = scalar_buf.try_clone()?;
        let secret_key = X25519SecretKey::from_secret_buffer(keypair_scalar)?;
        let keypair = ClientKeyPair::from_secret_key(secret_key)?;
        let public_key = *keypair.public_key();

        let scalar_handle = registry.register_secret(scalar_buf);
        let keypair_handle = registry.register_secret(keypair);

        let public_key_b64 = BASE64_STANDARD.encode(public_key.as_bytes());

        let mut salt = [0u8; KEYSTORE_SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let wrapping_secret = match derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            MemoryLockPolicy::BestEffort,
        ) {
            Ok(secret) => secret,
            Err(err) => {
                scalar_handle.purge_now();
                keypair_handle.purge_now();
                return Err(err.into());
            }
        };
        let wrapping_key = match PayloadKey::from_secret_buffer(wrapping_secret) {
            Ok(key) => key,
            Err(err) => {
                scalar_handle.purge_now();
                keypair_handle.purge_now();
                return Err(err.into());
            }
        };
        let wrapping_key_handle = registry.register_secret(wrapping_key);

        let aad = keystore_v1_aad(user_id.as_str(), device_id.as_str(), &public_key_b64);

        let ciphertext_res = scalar_handle.with_lock(|scalar| {
            let scalar_bytes = scalar.try_as_slice()?;
            wrapping_key_handle.with_lock(|key| {
                encrypt_bytes_pinned(CipherSuite::Aes256Gcm, key, aad.as_bytes(), scalar_bytes)
            })
        });

        scalar_handle.purge_now();
        keypair_handle.purge_now();
        wrapping_key_handle.purge_now();

        let ciphertext = ciphertext_res?;

        Ok(Self {
            format_version: KEYSTORE_FORMAT_VERSION_V1,
            user_id: user_id.as_str().to_owned(),
            device_id: device_id.as_str().to_owned(),
            algorithm: DEVICE_KEY_ALGORITHM_X25519.to_owned(),
            public_key_b64,
            public_key_mlkem768_b64: None,
            signing_algorithm: None,
            public_key_signing_b64: None,
            kdf: KeystoreKdfMetadata {
                algorithm: "argon2id".to_owned(),
                salt_b64: BASE64_STANDARD.encode(salt),
                memory_cost_kib: kdf_params.memory_cost_kib(),
                time_cost: kdf_params.time_cost(),
                parallelism: kdf_params.parallelism(),
            },
            cipher_suite: CipherSuite::Aes256Gcm,
            encrypted_private_key_b64: BASE64_STANDARD.encode(ciphertext),
            created_at: Utc::now(),
        })
    }

    /// Persists this encrypted keystore atomically with owner-only `0o600` permissions.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| {
            CliError::Serialization("failed to serialize encrypted device keystore".to_owned())
        })?;
        write_secure_file_atomic(path, &bytes)
    }

    /// Loads an encrypted device keystore (`version: 1`, `2`, or `3`) from `path`
    /// and validates format/algorithm/public-key metadata consistency fail-closed.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let bytes = fs::read(path)?;
        let keystore: Self = serde_json::from_slice(&bytes).map_err(|_| {
            CliError::Serialization("encrypted device keystore file is malformed".to_owned())
        })?;
        keystore.validate_metadata()?;
        Ok(keystore)
    }

    /// Validates that `user_id`, `device_id`, `format_version`, `algorithm`,
    /// `public_key_b64`, `public_key_mlkem768_b64`, `signing_algorithm`, and
    /// `public_key_signing_b64` are mutually consistent and parse cleanly.
    pub fn validate_metadata(&self) -> Result<DeviceKeyAlgorithm, CliError> {
        let _ = UserId::new(&self.user_id)?;
        let _ = DeviceId::new(&self.device_id)?;
        let _ = self.public_key()?;
        match self.format_version {
            KEYSTORE_FORMAT_VERSION_V1 => {
                if self.algorithm != DEVICE_KEY_ALGORITHM_X25519 {
                    return Err(CliError::Config(format!(
                        "v1 device keystore must use algorithm `{DEVICE_KEY_ALGORITHM_X25519}`, got `{}`",
                        self.algorithm
                    )));
                }
                if self.public_key_mlkem768_b64.is_some() {
                    return Err(CliError::Config(
                        "v1 classical device keystore must not contain public_key_mlkem768_b64"
                            .to_owned(),
                    ));
                }
                if self.signing_algorithm.is_some() || self.public_key_signing_b64.is_some() {
                    return Err(CliError::Config(
                        "v1 classical device keystore must not contain signing key metadata"
                            .to_owned(),
                    ));
                }
                Ok(DeviceKeyAlgorithm::X25519)
            }
            KEYSTORE_FORMAT_VERSION_V2 => {
                if self.algorithm != DEVICE_KEY_ALGORITHM_X25519_MLKEM768 {
                    return Err(CliError::Config(format!(
                        "v2 device keystore must use algorithm `{DEVICE_KEY_ALGORITHM_X25519_MLKEM768}`, got `{}`",
                        self.algorithm
                    )));
                }
                if self.mlkem768_public_key()?.is_none() {
                    return Err(CliError::Config(
                        "v2 hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    ));
                }
                if self.signing_algorithm.is_some() || self.public_key_signing_b64.is_some() {
                    return Err(CliError::Config(
                        "v2 hybrid device keystore must not contain signing key metadata"
                            .to_owned(),
                    ));
                }
                Ok(DeviceKeyAlgorithm::X25519MlKem768)
            }
            KEYSTORE_FORMAT_VERSION_V3 => {
                if self.algorithm != DEVICE_KEY_ALGORITHM_X25519_MLKEM768 {
                    return Err(CliError::Config(format!(
                        "v3 device keystore must use algorithm `{DEVICE_KEY_ALGORITHM_X25519_MLKEM768}`, got `{}`",
                        self.algorithm
                    )));
                }
                if self.mlkem768_public_key()?.is_none() {
                    return Err(CliError::Config(
                        "v3 hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    ));
                }
                if self.signing_algorithm.as_deref() != Some(SIGNING_ALGORITHM_ED25519) {
                    return Err(CliError::Config(format!(
                        "v3 device keystore must use signing_algorithm `{SIGNING_ALGORITHM_ED25519}`, got `{:?}`",
                        self.signing_algorithm
                    )));
                }
                if self.signing_public_key()?.is_none() {
                    return Err(CliError::Config(
                        "v3 device keystore is missing required public_key_signing_b64".to_owned(),
                    ));
                }
                Ok(DeviceKeyAlgorithm::X25519MlKem768)
            }
            other => Err(CliError::Config(format!(
                "unsupported device keystore version {other}"
            ))),
        }
    }

    /// Returns the validated [`DeviceKeyAlgorithm`] advertised by this keystore's public metadata.
    pub fn device_key_algorithm(&self) -> Result<DeviceKeyAlgorithm, CliError> {
        self.validate_metadata()
    }

    /// Returns the canonical non-secret cryptographic posture label for this keystore
    /// (`"pq_hybrid_x25519_mlkem768"` or `"classical_x25519"`).
    pub fn crypto_posture(&self) -> Result<&'static str, CliError> {
        match self.validate_metadata()? {
            DeviceKeyAlgorithm::X25519MlKem768 => Ok(CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768),
            DeviceKeyAlgorithm::X25519 => Ok(CRYPTO_POSTURE_CLASSICAL_X25519),
        }
    }

    /// Returns `true` if this keystore is a `version: 2` or `version: 3` hybrid
    /// `X25519 + ML-KEM-768` keystore.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        matches!(
            self.format_version,
            KEYSTORE_FORMAT_VERSION_V2 | KEYSTORE_FORMAT_VERSION_V3
        ) && self.algorithm == DEVICE_KEY_ALGORITHM_X25519_MLKEM768
            && self.public_key_mlkem768_b64.is_some()
    }

    /// Returns `true` if this keystore is a `version: 3` keystore carrying an Ed25519 `DPoP`
    /// signing key.
    #[must_use]
    pub fn has_signing_key(&self) -> bool {
        self.format_version == KEYSTORE_FORMAT_VERSION_V3
            && self.signing_algorithm.as_deref() == Some(SIGNING_ALGORITHM_ED25519)
            && self.public_key_signing_b64.is_some()
    }

    /// Decodes and returns the 32-byte [`X25519PublicKey`] stored in this keystore.
    pub fn public_key(&self) -> Result<X25519PublicKey, CliError> {
        let raw = BASE64_STANDARD
            .decode(self.public_key_b64.trim())
            .map_err(|_| {
                CliError::Config("keystore public_key_b64 is invalid base64".to_owned())
            })?;
        Ok(X25519PublicKey::try_from_slice(&raw)?)
    }

    /// Decodes and FIPS-203-validates the 1,184-byte [`MlKem768PublicKey`] if present.
    pub fn mlkem768_public_key(&self) -> Result<Option<MlKem768PublicKey>, CliError> {
        let Some(encoded) = self.public_key_mlkem768_b64.as_deref() else {
            return Ok(None);
        };
        let raw = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| {
            CliError::Config("keystore public_key_mlkem768_b64 is invalid base64".to_owned())
        })?;
        Ok(Some(MlKem768PublicKey::try_from_slice(&raw)?))
    }

    /// Decodes and strictly validates the 32-byte [`Ed25519VerifyingKey`] (`DPK_d`) if present.
    pub fn signing_public_key(&self) -> Result<Option<Ed25519VerifyingKey>, CliError> {
        let Some(encoded) = self.public_key_signing_b64.as_deref() else {
            return Ok(None);
        };
        let raw = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| {
            CliError::Config("keystore public_key_signing_b64 is invalid base64".to_owned())
        })?;
        Ok(Some(Ed25519VerifyingKey::try_from_slice(&raw)?))
    }

    /// Decodes and returns the [`HybridPublicKey`] if this is a v2 or v3 hybrid keystore.
    pub fn hybrid_public_key(&self) -> Result<Option<HybridPublicKey>, CliError> {
        match self.validate_metadata()? {
            DeviceKeyAlgorithm::X25519 => Ok(None),
            DeviceKeyAlgorithm::X25519MlKem768 => {
                let x25519 = self.public_key()?;
                let ml_kem_768 = self.mlkem768_public_key()?.ok_or_else(|| {
                    CliError::Config(
                        "hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    )
                })?;
                Ok(Some(HybridPublicKey { x25519, ml_kem_768 }))
            }
        }
    }

    /// Unlocks this encrypted keystore (`version: 1`, `2`, or `3`) using `passphrase`
    /// and [`MemoryLockPolicy::BestEffort`], returning the recovered swap-pinned
    /// [`UnlockedDeviceKeypair`] and verifying that all derived public keys match the
    /// authenticated keystore metadata fail-closed.
    pub fn unlock(
        &self,
        passphrase: &SecretText,
        registry: &PurgeRegistry,
    ) -> Result<UnlockedDeviceKeypair, CliError> {
        self.unlock_with_policy(passphrase, registry, MemoryLockPolicy::BestEffort)
    }

    /// Unlocks this encrypted keystore using `passphrase` under the explicit
    /// [`MemoryLockPolicy`] across key derivation, AEAD decryption, and all recovered
    /// secret key buffers.
    ///
    /// For v3 keystores, moves the decrypted 128-byte [`SecretBuffer`] zero-copy into
    /// [`HybridSignedDeviceKeypair`] (**1 pinned OS page steady-state**) and verifies all three
    /// recomputed public keys (`X25519`, `ML-KEM-768`, `Ed25519`) fail-closed.
    ///
    /// When `policy == MemoryLockPolicy::Required`, any OS page-locking denial
    /// (`RLIMIT_MEMLOCK` / Windows working-set quota exhaustion) fails closed with
    /// [`CliError::Crypto`] (`CryptoError::MemoryLockFailed`) while scrubbing and
    /// freeing every intermediate secret buffer before returning.
    #[allow(clippy::too_many_lines)]
    pub fn unlock_with_policy(
        &self,
        passphrase: &SecretText,
        registry: &PurgeRegistry,
        policy: MemoryLockPolicy,
    ) -> Result<UnlockedDeviceKeypair, CliError> {
        if self.kdf.algorithm != "argon2id" {
            return Err(CliError::Config(format!(
                "unsupported keystore KDF algorithm `{}`",
                self.kdf.algorithm
            )));
        }

        let _device_algorithm = self.validate_metadata()?;

        let salt = BASE64_STANDARD
            .decode(self.kdf.salt_b64.trim())
            .map_err(|_| CliError::Config("keystore salt_b64 is invalid base64".to_owned()))?;
        let kdf_params = KdfParams::new(
            self.kdf.memory_cost_kib,
            self.kdf.time_cost,
            self.kdf.parallelism,
        )?;
        let ciphertext = BASE64_STANDARD
            .decode(self.encrypted_private_key_b64.trim())
            .map_err(|_| {
                CliError::Config("keystore encrypted_private_key_b64 is invalid base64".to_owned())
            })?;
        let header = inspect_header(&ciphertext)?;
        if header.cipher_suite != self.cipher_suite {
            return Err(CliError::Config(format!(
                "keystore ciphertext cipher_suite {:?} does not match declared cipher_suite {:?}",
                header.cipher_suite, self.cipher_suite
            )));
        }

        let aad = match self.format_version {
            KEYSTORE_FORMAT_VERSION_V1 => {
                keystore_v1_aad(&self.user_id, &self.device_id, &self.public_key_b64)
            }
            KEYSTORE_FORMAT_VERSION_V2 => {
                let mlkem_b64 = self.public_key_mlkem768_b64.as_deref().ok_or_else(|| {
                    CliError::Config(
                        "v2 hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    )
                })?;
                keystore_v2_aad(
                    &self.user_id,
                    &self.device_id,
                    &self.algorithm,
                    &self.public_key_b64,
                    mlkem_b64,
                )
            }
            KEYSTORE_FORMAT_VERSION_V3 => {
                let mlkem_b64 = self.public_key_mlkem768_b64.as_deref().ok_or_else(|| {
                    CliError::Config(
                        "v3 hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    )
                })?;
                let signing_alg = self.signing_algorithm.as_deref().ok_or_else(|| {
                    CliError::Config(
                        "v3 device keystore is missing required signing_algorithm".to_owned(),
                    )
                })?;
                let signing_pk_b64 = self.public_key_signing_b64.as_deref().ok_or_else(|| {
                    CliError::Config(
                        "v3 device keystore is missing required public_key_signing_b64".to_owned(),
                    )
                })?;
                keystore_v3_aad(
                    &self.user_id,
                    &self.device_id,
                    &self.algorithm,
                    &self.public_key_b64,
                    mlkem_b64,
                    signing_alg,
                    signing_pk_b64,
                )
            }
            other => {
                return Err(CliError::Config(format!(
                    "unsupported device keystore version {other}"
                )));
            }
        };

        let wrapping_secret = derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            policy,
        )?;
        let wrapping_key = PayloadKey::from_secret_buffer(wrapping_secret)?;
        let wrapping_key_handle = registry.register_secret(wrapping_key);

        let decrypted_res = wrapping_key_handle
            .with_lock(|key| decrypt_bytes_with_policy(key, aad.as_bytes(), &ciphertext, policy));
        wrapping_key_handle.purge_now();
        let decrypted = decrypted_res?;

        match self.format_version {
            KEYSTORE_FORMAT_VERSION_V1 => {
                let decrypted_slice = decrypted.try_as_slice()?;
                if decrypted_slice.len() != X25519_SECRET_KEY_LEN {
                    return Err(CliError::Config(format!(
                        "decrypted v1 keystore scalar length mismatch: expected {X25519_SECRET_KEY_LEN}, got {}",
                        decrypted_slice.len()
                    )));
                }

                let pinned_scalar = SecretBuffer::with_policy(decrypted_slice, policy)?;
                drop(decrypted);

                let secret_key = X25519SecretKey::from_secret_buffer(pinned_scalar)?;
                let keypair = ClientKeyPair::from_secret_key(secret_key)?;

                let expected_pubkey = self.public_key()?;
                if keypair.public_key().as_bytes() != expected_pubkey.as_bytes() {
                    return Err(CliError::Config(
                        "decrypted X25519 private key does not match stored public key".to_owned(),
                    ));
                }

                Ok(UnlockedDeviceKeypair::Classical(keypair))
            }
            KEYSTORE_FORMAT_VERSION_V2 => {
                let decrypted_slice = decrypted.try_as_slice()?;
                if decrypted_slice.len() != HYBRID_KEYSTORE_PLAINTEXT_LEN {
                    return Err(CliError::Config(format!(
                        "decrypted v2 hybrid keystore length mismatch: expected {HYBRID_KEYSTORE_PLAINTEXT_LEN}, got {}",
                        decrypted_slice.len()
                    )));
                }

                let pinned_x25519 =
                    SecretBuffer::with_policy(&decrypted_slice[..X25519_SECRET_KEY_LEN], policy)?;
                let pinned_mlkem_seed =
                    SecretBuffer::with_policy(&decrypted_slice[X25519_SECRET_KEY_LEN..], policy)?;
                drop(decrypted);

                let x25519_sk = X25519SecretKey::from_secret_buffer(pinned_x25519)?;
                let mlkem_seed = MlKem768SecretSeed::from_secret_buffer(pinned_mlkem_seed)?;
                let keypair = HybridClientKeyPair::from_secret_keys(x25519_sk, mlkem_seed)?;

                let expected_x25519 = self.public_key()?;
                let expected_mlkem = self.mlkem768_public_key()?.ok_or_else(|| {
                    CliError::Config(
                        "v2 hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    )
                })?;

                if keypair.public_key().x25519.as_bytes() != expected_x25519.as_bytes() {
                    return Err(CliError::Config(
                        "decrypted X25519 private key does not match stored public key".to_owned(),
                    ));
                }
                if keypair.public_key().ml_kem_768.as_bytes() != expected_mlkem.as_bytes() {
                    return Err(CliError::Config(
                        "decrypted ML-KEM-768 seed does not match stored public_key_mlkem768"
                            .to_owned(),
                    ));
                }

                Ok(UnlockedDeviceKeypair::Hybrid(Box::new(keypair)))
            }
            KEYSTORE_FORMAT_VERSION_V3 => {
                // Zero-copy move of the decrypted 128-byte SecretBuffer directly into
                // HybridSignedDeviceKeypair (1 pinned OS page steady-state; zero extra SecretBuffers).
                let keypair = HybridSignedDeviceKeypair::from_packed_secret_buffer(decrypted)?;

                let expected_x25519 = self.public_key()?;
                let expected_mlkem = self.mlkem768_public_key()?.ok_or_else(|| {
                    CliError::Config(
                        "v3 hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    )
                })?;
                let expected_signing = self.signing_public_key()?.ok_or_else(|| {
                    CliError::Config(
                        "v3 device keystore is missing required public_key_signing_b64".to_owned(),
                    )
                })?;

                if keypair.x25519_public_key().as_bytes() != expected_x25519.as_bytes() {
                    return Err(CliError::Config(
                        "decrypted X25519 private key does not match stored public key".to_owned(),
                    ));
                }
                if keypair.public_key().ml_kem_768.as_bytes() != expected_mlkem.as_bytes() {
                    return Err(CliError::Config(
                        "decrypted ML-KEM-768 seed does not match stored public_key_mlkem768"
                            .to_owned(),
                    ));
                }
                if keypair.ed25519_verifying_key().as_bytes() != expected_signing.as_bytes() {
                    return Err(CliError::Config(
                        "decrypted Ed25519 DPoP seed does not match stored public_key_signing_b64"
                            .to_owned(),
                    ));
                }

                Ok(UnlockedDeviceKeypair::HybridSigned(Box::new(keypair)))
            }
            other => Err(CliError::Config(format!(
                "unsupported device keystore version {other}"
            ))),
        }
    }

    /// Returns the raw 32-byte X25519 public key bytes.
    pub fn public_key_bytes(&self) -> Result<[u8; X25519_PUBLIC_KEY_LEN], CliError> {
        Ok(*self.public_key()?.as_bytes())
    }
}

fn keystore_v1_aad(user_id: &str, device_id: &str, public_key_b64: &str) -> String {
    format!(
        "veil-cli:device-keystore:v{KEYSTORE_FORMAT_VERSION_V1}:{user_id}:{device_id}:{public_key_b64}"
    )
}

fn keystore_v2_aad(
    user_id: &str,
    device_id: &str,
    algorithm: &str,
    public_key_b64: &str,
    public_key_mlkem768_b64: &str,
) -> String {
    format!(
        "veil-cli:device-keystore:v{KEYSTORE_FORMAT_VERSION_V2}:{user_id}:{device_id}:{algorithm}:{public_key_b64}:{public_key_mlkem768_b64}"
    )
}

fn keystore_v3_aad(
    user_id: &str,
    device_id: &str,
    algorithm: &str,
    public_key_b64: &str,
    public_key_mlkem768_b64: &str,
    signing_algorithm: &str,
    public_key_signing_b64: &str,
) -> String {
    format!(
        "veil-cli:device-keystore:v{KEYSTORE_FORMAT_VERSION_V3}:{user_id}:{device_id}:{algorithm}:{public_key_b64}:{public_key_mlkem768_b64}:{signing_algorithm}:{public_key_signing_b64}"
    )
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use veil_crypto::{
        CryptoError, ED25519_PUBLIC_KEY_LEN, Ed25519SigningKey, ML_KEM_768_PUBLIC_KEY_LEN,
    };

    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn keystore_v3_hybrid_signed_roundtrip_single_page_and_tamper_rejection() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("dev_v3_01.keystore.json");
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_alice").unwrap();
        let device_id = DeviceId::new("dev_v3_01").unwrap();
        let passphrase = SecretText::new("CorrectHorseBatteryStaple!42");
        let wrong_passphrase = SecretText::new("WrongPassphrase!999999");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let ks = EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &device_id,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();
        assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);
        assert_eq!(KEYSTORE_FORMAT_VERSION, KEYSTORE_FORMAT_VERSION_V3);
        assert_eq!(ks.algorithm, DEVICE_KEY_ALGORITHM_X25519_MLKEM768);
        assert_eq!(
            ks.signing_algorithm.as_deref(),
            Some(SIGNING_ALGORITHM_ED25519)
        );
        assert!(ks.is_hybrid());
        assert!(ks.has_signing_key());
        assert_eq!(
            ks.crypto_posture().unwrap(),
            CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768
        );
        let mlkem_pk = ks.mlkem768_public_key().unwrap().unwrap();
        assert_eq!(mlkem_pk.as_bytes().len(), ML_KEM_768_PUBLIC_KEY_LEN);
        let signing_pk = ks.signing_public_key().unwrap().unwrap();
        assert_eq!(signing_pk.as_bytes().len(), ED25519_PUBLIC_KEY_LEN);

        ks.save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = EncryptedDeviceKeystore::load(&path).unwrap();
        let mut unlocked = loaded.unlock(&passphrase, &registry).unwrap();
        assert!(unlocked.is_hybrid());
        assert!(unlocked.has_signing_key());
        assert!(unlocked.hybrid_keypair().is_none());
        assert!(unlocked.x25519_secret_key().is_none());
        assert_eq!(unlocked.algorithm(), DeviceKeyAlgorithm::X25519MlKem768);
        assert_eq!(
            unlocked.crypto_posture(),
            CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768
        );

        // Single-SecretBuffer 1-OS-page steady-state guarantee (ADR-005 §3.1.2).
        let one_os_page = SecretBuffer::zeroed(1, MemoryLockPolicy::NoLock)
            .unwrap()
            .allocated_bytes();
        let hs = unlocked.hybrid_signed_keypair().unwrap();
        assert_eq!(
            hs.allocated_bytes(),
            one_os_page,
            "v3 HybridSignedDeviceKeypair must occupy exactly 1 OS page steady-state"
        );

        assert_eq!(
            BASE64_STANDARD.encode(unlocked.x25519_public_key().as_bytes()),
            loaded.public_key_b64
        );
        assert_eq!(
            BASE64_STANDARD.encode(unlocked.hybrid_public_key().unwrap().ml_kem_768.as_bytes()),
            loaded.public_key_mlkem768_b64.as_deref().unwrap()
        );
        assert_eq!(
            BASE64_STANDARD.encode(unlocked.ed25519_verifying_key().unwrap().as_bytes()),
            loaded.public_key_signing_b64.as_deref().unwrap()
        );

        // Sign and strictly verify with Ed25519 DPoP keypair.
        let msg = b"veil-v1-http-dpop\nGET\n/v1/test\ndev_v3_01\n1700000000\nnonce";
        let sig = unlocked.sign_ed25519(msg).unwrap();
        unlocked
            .ed25519_verifying_key()
            .unwrap()
            .verify_strict(msg, &sig)
            .unwrap();
        assert!(
            unlocked
                .ed25519_verifying_key()
                .unwrap()
                .verify_strict(b"tampered", &sig)
                .is_err()
        );

        let debug_str = format!("{unlocked:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!unlocked.is_purged());
        unlocked.purge();
        assert!(unlocked.is_purged());
        assert!(matches!(
            unlocked.sign_ed25519(msg).unwrap_err(),
            CryptoError::SecretPurged
        ));

        // Wrong passphrase must fail AEAD authentication.
        assert!(matches!(
            loaded.unlock(&wrong_passphrase, &registry).unwrap_err(),
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Transplanting device_id must fail AAD check.
        let mut tampered_device = loaded.clone();
        tampered_device.device_id = "dev_other_99".to_owned();
        assert!(matches!(
            tampered_device.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Swapping ML-KEM-768 public key with another valid key must fail AAD check.
        let other_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let mut tampered_mlkem = loaded.clone();
        tampered_mlkem.public_key_mlkem768_b64 =
            Some(BASE64_STANDARD.encode(other_kp.public_key().ml_kem_768.as_bytes()));
        assert!(matches!(
            tampered_mlkem.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Swapping Ed25519 signing public key with another valid key must fail AAD check.
        let other_ed = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let mut tampered_ed = loaded.clone();
        tampered_ed.public_key_signing_b64 =
            Some(BASE64_STANDARD.encode(other_ed.verifying_key().unwrap().as_bytes()));
        assert!(matches!(
            tampered_ed.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Downgrading format_version on v3 to v2 or v1 must fail closed.
        let mut downgraded_v2 = loaded.clone();
        downgraded_v2.format_version = KEYSTORE_FORMAT_VERSION_V2;
        assert!(matches!(
            downgraded_v2.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Config(_)
        ));

        let mut stripped_signing = loaded.clone();
        stripped_signing.format_version = KEYSTORE_FORMAT_VERSION_V2;
        stripped_signing.signing_algorithm = None;
        stripped_signing.public_key_signing_b64 = None;
        assert!(matches!(
            stripped_signing.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Invalid signing_algorithm must fail metadata validation.
        let mut bad_sig_alg = loaded.clone();
        bad_sig_alg.signing_algorithm = Some("rsa".to_owned());
        assert!(matches!(
            bad_sig_alg.validate_metadata().unwrap_err(),
            CliError::Config(_)
        ));

        // Corrupted plaintext length (96B instead of 128B under valid v3 AAD) must fail closed.
        let mut bad_len_ks = loaded.clone();
        let salt = BASE64_STANDARD.decode(&bad_len_ks.kdf.salt_b64).unwrap();
        let wrapping_secret = derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &fast_kdf,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        let wrapping_key = PayloadKey::from_secret_buffer(wrapping_secret).unwrap();
        let aad = keystore_v3_aad(
            &bad_len_ks.user_id,
            &bad_len_ks.device_id,
            &bad_len_ks.algorithm,
            &bad_len_ks.public_key_b64,
            bad_len_ks.public_key_mlkem768_b64.as_deref().unwrap(),
            bad_len_ks.signing_algorithm.as_deref().unwrap(),
            bad_len_ks.public_key_signing_b64.as_deref().unwrap(),
        );
        let short_ct = encrypt_bytes_pinned(
            CipherSuite::Aes256Gcm,
            &wrapping_key,
            aad.as_bytes(),
            &[9u8; HYBRID_KEYSTORE_PLAINTEXT_LEN],
        )
        .unwrap();
        bad_len_ks.encrypted_private_key_b64 = BASE64_STANDARD.encode(short_ct);
        assert!(matches!(
            bad_len_ks.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Config(msg) if msg.contains("expected 128")
        ));

        // Mismatched Ed25519 seed inside valid 128B ciphertext must fail post-decrypt key check.
        let mut mismatch_ks = loaded;
        let mismatched_plain = [0x42u8; HYBRID_SIGNED_KEYSTORE_PLAINTEXT_LEN];
        let mismatch_ct = encrypt_bytes_pinned(
            CipherSuite::Aes256Gcm,
            &wrapping_key,
            aad.as_bytes(),
            &mismatched_plain,
        )
        .unwrap();
        mismatch_ks.encrypted_private_key_b64 = BASE64_STANDARD.encode(mismatch_ct);
        assert!(matches!(
            mismatch_ks.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Config(msg) if msg.contains("does not match stored")
        ));
    }

    #[test]
    fn keystore_v2_hybrid_roundtrip_and_tamper_rejection() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("dev_hybrid_01.keystore.json");
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_alice").unwrap();
        let device_id = DeviceId::new("dev_hybrid_01").unwrap();
        let passphrase = SecretText::new("CorrectHorseBatteryStaple!42");
        let wrong_passphrase = SecretText::new("WrongPassphrase!999999");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let ks = EncryptedDeviceKeystore::generate_and_seal_v2(
            &user_id,
            &device_id,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();
        assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V2);
        assert_eq!(ks.algorithm, DEVICE_KEY_ALGORITHM_X25519_MLKEM768);
        assert!(ks.is_hybrid());
        assert!(!ks.has_signing_key());
        assert!(ks.signing_algorithm.is_none());
        assert!(ks.public_key_signing_b64.is_none());
        assert_eq!(
            ks.crypto_posture().unwrap(),
            CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768
        );
        let mlkem_pk = ks.mlkem768_public_key().unwrap().unwrap();
        assert_eq!(mlkem_pk.as_bytes().len(), ML_KEM_768_PUBLIC_KEY_LEN);

        ks.save(&path).unwrap();
        let raw_json = fs::read_to_string(&path).unwrap();
        assert!(!raw_json.contains("signing_algorithm"));
        assert!(!raw_json.contains("public_key_signing_b64"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = EncryptedDeviceKeystore::load(&path).unwrap();
        let mut unlocked = loaded.unlock(&passphrase, &registry).unwrap();
        assert!(unlocked.is_hybrid());
        assert!(!unlocked.has_signing_key());
        assert!(unlocked.ed25519_verifying_key().is_none());
        assert!(matches!(
            unlocked.sign_ed25519(b"msg").unwrap_err(),
            CryptoError::InvalidSignature(_)
        ));
        assert_eq!(unlocked.algorithm(), DeviceKeyAlgorithm::X25519MlKem768);
        assert_eq!(
            unlocked.crypto_posture(),
            CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768
        );
        assert_eq!(
            BASE64_STANDARD.encode(unlocked.x25519_public_key().as_bytes()),
            loaded.public_key_b64
        );
        assert_eq!(
            BASE64_STANDARD.encode(unlocked.hybrid_public_key().unwrap().ml_kem_768.as_bytes()),
            loaded.public_key_mlkem768_b64.as_deref().unwrap()
        );

        let debug_str = format!("{unlocked:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!unlocked.is_purged());
        unlocked.purge();
        assert!(unlocked.is_purged());

        // Wrong passphrase must fail AEAD authentication.
        let wrong_err = loaded.unlock(&wrong_passphrase, &registry).unwrap_err();
        assert!(matches!(
            wrong_err,
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Transplanting keystore metadata to another device_id must fail AAD check.
        let mut tampered_device = loaded.clone();
        tampered_device.device_id = "dev_other_99".to_owned();
        let tamper_err = tampered_device.unlock(&passphrase, &registry).unwrap_err();
        assert!(matches!(
            tamper_err,
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Swapping ML-KEM-768 public key with another valid key must fail AAD check.
        let other_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let mut tampered_mlkem = loaded.clone();
        tampered_mlkem.public_key_mlkem768_b64 =
            Some(BASE64_STANDARD.encode(other_kp.public_key().ml_kem_768.as_bytes()));
        let mlkem_tamper_err = tampered_mlkem.unlock(&passphrase, &registry).unwrap_err();
        assert!(matches!(
            mlkem_tamper_err,
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Downgrading format_version or algorithm on a v2 keystore must fail closed.
        let mut downgraded_ver = loaded.clone();
        downgraded_ver.format_version = KEYSTORE_FORMAT_VERSION_V1;
        assert!(matches!(
            downgraded_ver.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Config(_)
        ));

        let mut downgraded_alg = loaded;
        downgraded_alg.algorithm = DEVICE_KEY_ALGORITHM_X25519.to_owned();
        assert!(matches!(
            downgraded_alg.unlock(&passphrase, &registry).unwrap_err(),
            CliError::Config(_)
        ));
    }

    #[test]
    fn keystore_v1_classical_backward_compatible_unlock_and_tamper_rejection() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("dev_legacy_01.keystore.json");
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_bob").unwrap();
        let device_id = DeviceId::new("dev_legacy_01").unwrap();
        let passphrase = SecretText::new("LegacyPassphrase!98765");
        let wrong_passphrase = SecretText::new("WrongPassphrase!11111");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let ks = EncryptedDeviceKeystore::generate_and_seal_classical(
            &user_id,
            &device_id,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();
        assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V1);
        assert_eq!(ks.algorithm, DEVICE_KEY_ALGORITHM_X25519);
        assert!(ks.public_key_mlkem768_b64.is_none());
        assert!(!ks.is_hybrid());
        assert!(!ks.has_signing_key());
        assert_eq!(
            ks.crypto_posture().unwrap(),
            CRYPTO_POSTURE_CLASSICAL_X25519
        );

        ks.save(&path).unwrap();
        let raw_json = fs::read_to_string(&path).unwrap();
        assert!(!raw_json.contains("public_key_mlkem768_b64"));
        assert!(!raw_json.contains("signing_algorithm"));
        assert!(!raw_json.contains("public_key_signing_b64"));

        let loaded = EncryptedDeviceKeystore::load(&path).unwrap();
        let unlocked = loaded.unlock(&passphrase, &registry).unwrap();
        assert!(!unlocked.is_hybrid());
        assert!(!unlocked.has_signing_key());
        assert!(unlocked.hybrid_keypair().is_none());
        assert_eq!(unlocked.algorithm(), DeviceKeyAlgorithm::X25519);
        assert_eq!(unlocked.crypto_posture(), CRYPTO_POSTURE_CLASSICAL_X25519);
        assert_eq!(
            BASE64_STANDARD.encode(unlocked.x25519_public_key().as_bytes()),
            loaded.public_key_b64
        );

        let wrong_err = loaded.unlock(&wrong_passphrase, &registry).unwrap_err();
        assert!(matches!(
            wrong_err,
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        let mut tampered = loaded;
        tampered.device_id = "dev_other_99".to_owned();
        let tamper_err = tampered.unlock(&passphrase, &registry).unwrap_err();
        assert!(matches!(
            tamper_err,
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn keystore_v2_rejects_corrupted_plaintext_length() {
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_charlie").unwrap();
        let device_id = DeviceId::new("dev_bad_len").unwrap();
        let passphrase = SecretText::new("CorruptLenPass!42");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let mut ks = EncryptedDeviceKeystore::generate_and_seal_v2(
            &user_id,
            &device_id,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();

        // Re-encrypt a 32-byte plaintext under the valid v2 AAD to simulate a truncated payload.
        let salt = BASE64_STANDARD.decode(&ks.kdf.salt_b64).unwrap();
        let wrapping_secret = derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &fast_kdf,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        let wrapping_key = PayloadKey::from_secret_buffer(wrapping_secret).unwrap();
        let aad = keystore_v2_aad(
            &ks.user_id,
            &ks.device_id,
            &ks.algorithm,
            &ks.public_key_b64,
            ks.public_key_mlkem768_b64.as_deref().unwrap(),
        );
        let short_ct = encrypt_bytes_pinned(
            CipherSuite::Aes256Gcm,
            &wrapping_key,
            aad.as_bytes(),
            &[7u8; 32],
        )
        .unwrap();
        ks.encrypted_private_key_b64 = BASE64_STANDARD.encode(short_ct);

        let err = ks.unlock(&passphrase, &registry).unwrap_err();
        assert!(matches!(err, CliError::Config(msg) if msg.contains("expected 96")));
    }

    #[test]
    fn validate_metadata_rejects_invalid_user_and_device_ids() {
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_valid_meta").unwrap();
        let device_id = DeviceId::new("dev_valid_meta").unwrap();
        let passphrase = SecretText::new("ValidMetaPass!2026");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let ks = EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &device_id,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();

        let mut bad_user = ks.clone();
        bad_user.user_id = "../escape".to_owned();
        assert!(bad_user.validate_metadata().is_err());

        let mut bad_device = ks;
        bad_device.device_id = "dev/bad".to_owned();
        assert!(bad_device.validate_metadata().is_err());
    }

    #[test]
    fn keystore_unlock_with_policy_required_pins_v1_v2_and_v3_keys() {
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_pin_req").unwrap();
        let device_v3 = DeviceId::new("dev_pin_req_v3").unwrap();
        let device_v2 = DeviceId::new("dev_pin_req_v2").unwrap();
        let device_v1 = DeviceId::new("dev_pin_req_v1").unwrap();
        let passphrase = SecretText::new("StrictPinningPass!2026");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let ks_v3 = EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &device_v3,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();
        let mut unlocked_v3 = ks_v3
            .unlock_with_policy(&passphrase, &registry, MemoryLockPolicy::Required)
            .unwrap();
        assert_eq!(unlocked_v3.policy(), MemoryLockPolicy::Required);
        assert!(unlocked_v3.is_locked());
        assert!(unlocked_v3.has_signing_key());
        unlocked_v3.purge();

        let ks_v2 = EncryptedDeviceKeystore::generate_and_seal_v2(
            &user_id,
            &device_v2,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();
        let mut unlocked_v2 = ks_v2
            .unlock_with_policy(&passphrase, &registry, MemoryLockPolicy::Required)
            .unwrap();
        assert_eq!(unlocked_v2.policy(), MemoryLockPolicy::Required);
        assert!(unlocked_v2.is_locked());
        unlocked_v2.purge();

        let ks_v1 = EncryptedDeviceKeystore::generate_and_seal_classical(
            &user_id,
            &device_v1,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();
        let mut unlocked_v1 = ks_v1
            .unlock_with_policy(&passphrase, &registry, MemoryLockPolicy::Required)
            .unwrap();
        assert_eq!(unlocked_v1.policy(), MemoryLockPolicy::Required);
        assert!(unlocked_v1.is_locked());
        unlocked_v1.purge();
    }

    #[test]
    fn keystore_unlock_with_policy_required_fails_closed_and_scrubs_on_every_pinning_denial_point()
    {
        use veil_crypto::CryptoError;
        use veil_crypto::memory::test_hooks::ScopedMemoryLockFailureGuard;

        const CHILD_ENV: &str = "VEIL_TEST_KEYSTORE_LOCK_DENIAL_CHILD";

        if std::env::var_os(CHILD_ENV).is_some() {
            let registry = PurgeRegistry::new();
            let user_id = UserId::new("usr_lock_denial").unwrap();
            let device_v2 = DeviceId::new("dev_lock_denial_v2").unwrap();
            let device_v3 = DeviceId::new("dev_lock_denial_v3").unwrap();
            let passphrase = SecretText::new("DenialPinningPass!2026");
            let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

            let ks_v2 = EncryptedDeviceKeystore::generate_and_seal_v2(
                &user_id,
                &device_v2,
                &passphrase,
                fast_kdf,
                &registry,
            )
            .unwrap();

            // Sweep all 5 lock allocation points during legacy v2 hybrid unlock
            // (external_aad uses MemoryLockPolicy::NoLock):
            // 0: derive_master_key, 1: derive_stream_subkey, 2: decrypt output,
            // 3: pinned_x25519, 4: pinned_mlkem_seed.
            for fail_after in 0..=4usize {
                let op_reg = PurgeRegistry::new();
                let _deny = ScopedMemoryLockFailureGuard::fail_after(fail_after);
                let err = ks_v2
                    .unlock_with_policy(&passphrase, &op_reg, MemoryLockPolicy::Required)
                    .unwrap_err();
                assert!(
                    matches!(err, CliError::Crypto(CryptoError::MemoryLockFailed(_))),
                    "v2 fail_after={fail_after} must fail closed with MemoryLockFailed, got {err:?}"
                );
                let report = op_reg.on_file_close();
                assert_eq!(
                    report.purged_targets, 0,
                    "v2 wrapping key handle must already be purged on failure at fail_after={fail_after}"
                );
            }

            let ks_v3 = EncryptedDeviceKeystore::generate_and_seal(
                &user_id,
                &device_v3,
                &passphrase,
                fast_kdf,
                &registry,
            )
            .unwrap();

            // Sweep all 3 lock allocation points during v3 zero-copy single-SecretBuffer unlock
            // (external_aad uses MemoryLockPolicy::NoLock, achieving ADR-005 §3.1.2's exact
            // 2 pinned OS pages peak and 1 pinned OS page steady-state):
            // 0: derive_master_key (wrapping_key = 1 page),
            // 1: derive_stream_subkey (ephemeral subkey dropped inside CipherEngine::new -> peak 2 pages),
            // 2: decrypt output (128B plaintext moved zero-copy into HybridSignedDeviceKeypair -> peak 2 pages, 1 steady-state).
            for fail_after in 0..=2usize {
                let op_reg = PurgeRegistry::new();
                let _deny = ScopedMemoryLockFailureGuard::fail_after(fail_after);
                let err = ks_v3
                    .unlock_with_policy(&passphrase, &op_reg, MemoryLockPolicy::Required)
                    .unwrap_err();
                assert!(
                    matches!(err, CliError::Crypto(CryptoError::MemoryLockFailed(_))),
                    "v3 fail_after={fail_after} must fail closed with MemoryLockFailed, got {err:?}"
                );
                let report = op_reg.on_file_close();
                assert_eq!(
                    report.purged_targets, 0,
                    "v3 wrapping key handle must already be purged on failure at fail_after={fail_after}"
                );
            }

            // Confirm v3 allocates strictly 3 lock points (fail_after=3 succeeds, peak 2 live pages!).
            {
                let op_reg = PurgeRegistry::new();
                let _deny = ScopedMemoryLockFailureGuard::fail_after(3);
                let mut unlocked = ks_v3
                    .unlock_with_policy(&passphrase, &op_reg, MemoryLockPolicy::Required)
                    .unwrap();
                assert!(unlocked.is_locked());
                assert!(unlocked.has_signing_key());
                unlocked.purge();
            }

            // Explicit BestEffort under immediate pinning denial must succeed unpinned for v3.
            {
                let op_reg = PurgeRegistry::new();
                let _deny = ScopedMemoryLockFailureGuard::fail_immediately();
                let mut unlocked = ks_v3
                    .unlock_with_policy(&passphrase, &op_reg, MemoryLockPolicy::BestEffort)
                    .unwrap();
                assert_eq!(unlocked.policy(), MemoryLockPolicy::BestEffort);
                assert!(!unlocked.is_locked());
                assert_eq!(
                    unlocked.x25519_public_key().as_bytes(),
                    ks_v3.public_key().unwrap().as_bytes()
                );
                assert_eq!(
                    unlocked.ed25519_verifying_key().unwrap().as_bytes(),
                    ks_v3.signing_public_key().unwrap().unwrap().as_bytes()
                );
                unlocked.purge();
            }
            return;
        }

        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .env(CHILD_ENV, "1")
            .arg("--exact")
            .arg("keystore::tests::keystore_unlock_with_policy_required_fails_closed_and_scrubs_on_every_pinning_denial_point")
            .arg("--nocapture")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "isolated keystore memory-lock denial child test failed: {status}"
        );
    }

    #[test]
    fn unwrap_classical_envelopes_enforces_expected_key_version_unconditionally() {
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_cls_ver").unwrap();
        let device_id = DeviceId::new("dev_cls_ver").unwrap();
        let passphrase = SecretText::new("ClassicalVerPass!2026");
        let ks_v3 = EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &device_id,
            &passphrase,
            KdfParams::new(1024, 1, 1).unwrap(),
            &registry,
        )
        .unwrap();
        let mut unlocked = ks_v3.unlock(&passphrase, &registry).unwrap();
        let x25519_pk = unlocked.x25519_public_key();
        let alg = veil_crypto::KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm;
        let pol = MemoryLockPolicy::BestEffort;

        let dek = generate_symmetric_key(pol).unwrap();
        let file_env = FileKeyEnvelope::wrap(
            &dek,
            "ws_cls",
            "doc_cls",
            device_id.as_str(),
            CipherSuite::Aes256Gcm,
            3,
            alg,
            x25519_pk,
        )
        .unwrap();
        for bad_ver in [0, 2] {
            let err = unlocked
                .unwrap_file_envelope(
                    &file_env,
                    "ws_cls",
                    "doc_cls",
                    device_id.as_str(),
                    bad_ver,
                    pol,
                )
                .unwrap_err();
            assert!(matches!(
                err,
                CliError::Crypto(CryptoError::EnvelopeValidationFailed(_))
            ));
        }
        let unwrapped_dek = unlocked
            .unwrap_file_envelope(&file_env, "ws_cls", "doc_cls", device_id.as_str(), 3, pol)
            .unwrap();
        assert_eq!(
            unwrapped_dek.try_as_slice().unwrap(),
            dek.try_as_slice().unwrap()
        );

        let wk = generate_symmetric_key(pol).unwrap();
        let ws_env =
            WorkspaceKeyEnvelope::wrap(&wk, "ws_cls", device_id.as_str(), 4, alg, x25519_pk)
                .unwrap();
        for bad_ver in [0, 3] {
            let err = unlocked
                .unwrap_workspace_envelope(&ws_env, "ws_cls", device_id.as_str(), bad_ver, pol)
                .unwrap_err();
            assert!(matches!(
                err,
                CliError::Crypto(CryptoError::EnvelopeValidationFailed(_))
            ));
        }
        let unwrapped_wk = unlocked
            .unwrap_workspace_envelope(&ws_env, "ws_cls", device_id.as_str(), 4, pol)
            .unwrap();
        assert_eq!(
            unwrapped_wk.try_as_slice().unwrap(),
            wk.try_as_slice().unwrap()
        );
        unlocked.purge();
    }

    #[test]
    fn keystore_unlock_rejects_mismatched_ciphertext_cipher_suite() {
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_suite_mismatch").unwrap();
        let device_id = DeviceId::new("dev_suite_mismatch").unwrap();
        let passphrase = SecretText::new("SuiteMismatchPass!2026");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let mut ks = EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &device_id,
            &passphrase,
            fast_kdf,
            &registry,
        )
        .unwrap();
        // Mutate the JSON-declared cipher_suite away from the stream header's Aes256Gcm.
        ks.cipher_suite = CipherSuite::ChaCha20Poly1305;

        let err = ks.unlock(&passphrase, &registry).unwrap_err();
        assert!(
            matches!(err, CliError::Config(ref msg) if msg.contains("cipher_suite")),
            "expected cipher_suite mismatch error, got {err:?}"
        );
    }
}
