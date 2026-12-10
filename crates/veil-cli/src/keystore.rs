//! Encrypted local device keystore (v2 Hybrid `X25519 + ML-KEM-768` and backward-compatible
//! v1 classical `X25519`) backed by Argon2id (`derive_master_key`) and AEAD
//! (`encrypt_bytes` / `decrypt_bytes`) over swap-pinned [`SecretBuffer`]s.
//!
//! # Zero-Knowledge & Memory-Hygiene Invariants
//! - Client private scalars (32-byte X25519) and FIPS 203 ML-KEM-768 64-byte `(d || z)` seeds
//!   are generated and manipulated strictly inside swap-pinned [`SecretBuffer`] pages via
//!   `veil-crypto`.
//! - Only public keys (32-byte X25519 and, for v2 hybrid devices, 1,184-byte ML-KEM-768) are
//!   ever transmitted to the Orchestration Server.
//! - Private key material is NEVER written to disk in plaintext; it is sealed with AES-256-GCM
//!   under an Argon2id key derived from the user's passphrase, with domain-separated AAD binding
//!   format version, `user_id`, `device_id`, algorithm, and public keys.
//! - All secret buffers (combined 96B plaintext, keypairs, Argon2id key) are registered with a
//!   [`PurgeRegistry`] and scrubbed before returning.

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
    CipherSuite, ClientKeyPair, HybridClientKeyPair, HybridPublicKey, KdfParams,
    ML_KEM_768_SEED_LEN, MemoryLockPolicy, MlKem768PublicKey, MlKem768SecretSeed, PayloadKey,
    PurgeRegistry, Purgeable, SecretBuffer, X25519_PUBLIC_KEY_LEN, X25519_SECRET_KEY_LEN,
    X25519PublicKey, X25519SecretKey, decrypt_bytes_with_policy, derive_master_key,
    encrypt_bytes_pinned, generate_symmetric_key,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CliError;
use crate::secret::SecretText;
use crate::session::write_secure_file_atomic;

/// Legacy classical X25519 on-disk encrypted device keystore schema version.
pub const KEYSTORE_FORMAT_VERSION_V1: u16 = 1;

/// Post-Quantum Hybrid `X25519 + ML-KEM-768` on-disk encrypted device keystore schema version.
pub const KEYSTORE_FORMAT_VERSION_V2: u16 = 2;

/// Current default on-disk encrypted device keystore schema version (`v2` hybrid PQ).
pub const KEYSTORE_FORMAT_VERSION: u16 = KEYSTORE_FORMAT_VERSION_V2;

/// Salt length in bytes (256 bits) for per-device Argon2id keystore encryption.
pub const KEYSTORE_SALT_LEN: usize = 32;

/// Canonical non-secret cryptographic posture label for a v2 hybrid PQ device.
pub const CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768: &str = "pq_hybrid_x25519_mlkem768";

/// Canonical non-secret cryptographic posture label for a v1 legacy classical X25519 device.
pub const CRYPTO_POSTURE_CLASSICAL_X25519: &str = "classical_x25519";

/// Total plaintext length sealed inside a v2 hybrid keystore (`32B X25519 || 64B ML-KEM-768 seed`).
const HYBRID_KEYSTORE_PLAINTEXT_LEN: usize = X25519_SECRET_KEY_LEN + ML_KEM_768_SEED_LEN;

/// Unlocked in-memory device keypair supporting both v2 Post-Quantum Hybrid
/// (`X25519 + ML-KEM-768`) and legacy v1 classical (`X25519`) keystores.
///
/// Intentionally does NOT implement `Serialize` or `Clone`, redacts all secret
/// material in `Debug`, and zeroizes all pinned buffers on drop or [`Purgeable::purge`].
pub enum UnlockedDeviceKeypair {
    /// Legacy v1 classical X25519 device keypair.
    Classical(ClientKeyPair),
    /// Post-Quantum Hybrid v2 `X25519 + ML-KEM-768` device keypair.
    Hybrid(Box<HybridClientKeyPair>),
}

impl UnlockedDeviceKeypair {
    /// Returns the X25519 private key component (available on both classical and hybrid devices
    /// so hybrid devices seamlessly unwrap pre-migration classical envelopes).
    #[must_use]
    pub fn x25519_secret_key(&self) -> &X25519SecretKey {
        match self {
            Self::Classical(kp) => kp.secret_key(),
            Self::Hybrid(kp) => kp.x25519_secret_key(),
        }
    }

    /// Returns the 32-byte X25519 public key component.
    #[must_use]
    pub fn x25519_public_key(&self) -> &X25519PublicKey {
        match self {
            Self::Classical(kp) => kp.public_key(),
            Self::Hybrid(kp) => &kp.public_key().x25519,
        }
    }

    /// Returns the underlying [`HybridClientKeyPair`] if this device is PQ-hybrid capable.
    #[must_use]
    pub fn hybrid_keypair(&self) -> Option<&HybridClientKeyPair> {
        match self {
            Self::Classical(_) => None,
            Self::Hybrid(kp) => Some(kp.as_ref()),
        }
    }

    /// Returns the [`HybridPublicKey`] if this device is PQ-hybrid capable.
    #[must_use]
    pub fn hybrid_public_key(&self) -> Option<&HybridPublicKey> {
        match self {
            Self::Classical(_) => None,
            Self::Hybrid(kp) => Some(kp.public_key()),
        }
    }

    /// Returns `true` if this unlocked device keypair supports Post-Quantum Hybrid
    /// `X25519 + ML-KEM-768`.
    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }

    /// Returns the canonical [`DeviceKeyAlgorithm`] for this keypair.
    #[must_use]
    pub const fn algorithm(&self) -> DeviceKeyAlgorithm {
        match self {
            Self::Classical(_) => DeviceKeyAlgorithm::X25519,
            Self::Hybrid(_) => DeviceKeyAlgorithm::X25519MlKem768,
        }
    }

    /// Returns the canonical non-secret cryptographic posture identifier for UI/status reporting.
    #[must_use]
    pub const fn crypto_posture(&self) -> &'static str {
        match self {
            Self::Classical(_) => CRYPTO_POSTURE_CLASSICAL_X25519,
            Self::Hybrid(_) => CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768,
        }
    }

    /// Returns `true` if the underlying private key pages are OS-locked against swap.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        match self {
            Self::Classical(kp) => kp.is_locked(),
            Self::Hybrid(kp) => kp.is_locked(),
        }
    }

    /// Returns the [`MemoryLockPolicy`] used to allocate this keypair.
    #[must_use]
    pub fn policy(&self) -> MemoryLockPolicy {
        match self {
            Self::Classical(kp) => kp.policy(),
            Self::Hybrid(kp) => kp.policy(),
        }
    }

    /// Returns `true` if the underlying secret material has been purged.
    #[must_use]
    pub fn is_purged(&self) -> bool {
        match self {
            Self::Classical(kp) => kp.is_purged(),
            Self::Hybrid(kp) => kp.is_purged(),
        }
    }

    /// Immediately scrubs all private key material in place.
    pub fn purge(&mut self) {
        match self {
            Self::Classical(kp) => kp.purge(),
            Self::Hybrid(kp) => kp.purge(),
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
/// Supports both:
/// - `format_version == 2` (`algorithm == "x25519-mlkem768"`): seals 96 bytes
///   (`32B X25519 scalar || 64B FIPS 203 ML-KEM-768 (d || z) seed`) and stores both public keys.
/// - `format_version == 1` (`algorithm == "x25519"`): legacy classical keystore sealing 32 bytes
///   (`32B X25519 scalar`) with `public_key_mlkem768_b64: None`.
///
/// Contains strictly public metadata, KDF parameters, and AEAD ciphertext —
/// NEVER raw private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedDeviceKeystore {
    /// Schema format version (`KEYSTORE_FORMAT_VERSION_V1` or `KEYSTORE_FORMAT_VERSION_V2`).
    pub format_version: u16,
    /// Owning Veil account identifier bound into AEAD AAD.
    pub user_id: String,
    /// Validated Veil device identifier bound into AEAD AAD.
    pub device_id: String,
    /// Asymmetric algorithm identifier (`"x25519-mlkem768"` for v2, `"x25519"` for v1).
    pub algorithm: String,
    /// Standard Base64-encoded 32-byte X25519 public key (safe for server enrollment).
    pub public_key_b64: String,
    /// Standard Base64-encoded 1,184-byte FIPS 203 ML-KEM-768 encapsulation key
    /// (present iff `format_version == 2` / `algorithm == "x25519-mlkem768"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_mlkem768_b64: Option<String>,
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
    /// Generates a fresh Post-Quantum Hybrid `X25519 + ML-KEM-768` device keypair (`version: 2`)
    /// strictly inside swap-pinned [`SecretBuffer`] pages, seals the 96-byte private secret
    /// (`32B X25519 scalar || 64B ML-KEM-768 (d || z) seed`) under an Argon2id key derived from
    /// `passphrase` with v2 AAD binding version, `user_id`, `device_id`, `algorithm`, and both
    /// public keys, immediately purges all in-memory secrets, and returns the encrypted keystore.
    pub fn generate_and_seal(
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

    /// Loads an encrypted device keystore (`version: 1` or `version: 2`) from `path`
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
    /// `public_key_b64`, and `public_key_mlkem768_b64` are mutually consistent and parse cleanly.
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

    /// Returns `true` if this keystore is a `version: 2` hybrid `X25519 + ML-KEM-768` keystore.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        self.format_version == KEYSTORE_FORMAT_VERSION_V2
            && self.algorithm == DEVICE_KEY_ALGORITHM_X25519_MLKEM768
            && self.public_key_mlkem768_b64.is_some()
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

    /// Decodes and returns the [`HybridPublicKey`] if this is a v2 hybrid keystore.
    pub fn hybrid_public_key(&self) -> Result<Option<HybridPublicKey>, CliError> {
        match self.validate_metadata()? {
            DeviceKeyAlgorithm::X25519 => Ok(None),
            DeviceKeyAlgorithm::X25519MlKem768 => {
                let x25519 = self.public_key()?;
                let ml_kem_768 = self.mlkem768_public_key()?.ok_or_else(|| {
                    CliError::Config(
                        "v2 hybrid device keystore is missing required public_key_mlkem768_b64"
                            .to_owned(),
                    )
                })?;
                Ok(Some(HybridPublicKey { x25519, ml_kem_768 }))
            }
        }
    }

    /// Unlocks this encrypted keystore (`version: 1` or `version: 2`) using `passphrase`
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

        let device_algorithm = self.validate_metadata()?;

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

        let aad = match device_algorithm {
            DeviceKeyAlgorithm::X25519 => {
                keystore_v1_aad(&self.user_id, &self.device_id, &self.public_key_b64)
            }
            DeviceKeyAlgorithm::X25519MlKem768 => {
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

        let decrypted_slice = decrypted.try_as_slice()?;

        match device_algorithm {
            DeviceKeyAlgorithm::X25519 => {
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
            DeviceKeyAlgorithm::X25519MlKem768 => {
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

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use veil_crypto::{CryptoError, ML_KEM_768_PUBLIC_KEY_LEN};

    use super::*;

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

        let ks = EncryptedDeviceKeystore::generate_and_seal(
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
        assert_eq!(
            ks.crypto_posture().unwrap(),
            CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768
        );
        let mlkem_pk = ks.mlkem768_public_key().unwrap().unwrap();
        assert_eq!(mlkem_pk.as_bytes().len(), ML_KEM_768_PUBLIC_KEY_LEN);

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
        assert_eq!(
            ks.crypto_posture().unwrap(),
            CRYPTO_POSTURE_CLASSICAL_X25519
        );

        ks.save(&path).unwrap();
        let raw_json = fs::read_to_string(&path).unwrap();
        assert!(!raw_json.contains("public_key_mlkem768_b64"));

        let loaded = EncryptedDeviceKeystore::load(&path).unwrap();
        let unlocked = loaded.unlock(&passphrase, &registry).unwrap();
        assert!(!unlocked.is_hybrid());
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

        let mut ks = EncryptedDeviceKeystore::generate_and_seal(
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
    fn keystore_unlock_with_policy_required_pins_both_v1_and_v2_keys() {
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_pin_req").unwrap();
        let device_v2 = DeviceId::new("dev_pin_req_v2").unwrap();
        let device_v1 = DeviceId::new("dev_pin_req_v1").unwrap();
        let passphrase = SecretText::new("StrictPinningPass!2026");
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

        let ks_v2 = EncryptedDeviceKeystore::generate_and_seal(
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
            let device_id = DeviceId::new("dev_lock_denial").unwrap();
            let passphrase = SecretText::new("DenialPinningPass!2026");
            let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();

            let ks = EncryptedDeviceKeystore::generate_and_seal(
                &user_id,
                &device_id,
                &passphrase,
                fast_kdf,
                &registry,
            )
            .unwrap();

            // Sweep all 6 lock allocation points during v2 hybrid unlock:
            // 0: derive_master_key, 1: derive_stream_subkey, 2: external_aad,
            // 3: decrypt output, 4: pinned_x25519, 5: pinned_mlkem_seed.
            for fail_after in 0..=5usize {
                let op_reg = PurgeRegistry::new();
                let _deny = ScopedMemoryLockFailureGuard::fail_after(fail_after);
                let err = ks
                    .unlock_with_policy(&passphrase, &op_reg, MemoryLockPolicy::Required)
                    .unwrap_err();
                assert!(
                    matches!(err, CliError::Crypto(CryptoError::MemoryLockFailed(_))),
                    "fail_after={fail_after} must fail closed with MemoryLockFailed, got {err:?}"
                );
                let report = op_reg.on_file_close();
                assert_eq!(
                    report.purged_targets, 0,
                    "wrapping key handle must already be purged on failure at fail_after={fail_after}"
                );
            }

            // Explicit BestEffort under immediate pinning denial must succeed unpinned.
            {
                let op_reg = PurgeRegistry::new();
                let _deny = ScopedMemoryLockFailureGuard::fail_immediately();
                let mut unlocked = ks
                    .unlock_with_policy(&passphrase, &op_reg, MemoryLockPolicy::BestEffort)
                    .unwrap();
                assert_eq!(unlocked.policy(), MemoryLockPolicy::BestEffort);
                assert!(!unlocked.is_locked());
                assert_eq!(
                    unlocked.x25519_public_key().as_bytes(),
                    ks.public_key().unwrap().as_bytes()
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
}
