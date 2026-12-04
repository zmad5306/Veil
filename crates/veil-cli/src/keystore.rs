//! Encrypted local X25519 device keystore backed by Argon2id (`derive_master_key`)
//! and AEAD (`encrypt_bytes` / `decrypt_bytes`) over swap-pinned [`SecretBuffer`]s.
//!
//! # Zero-Knowledge & Memory-Hygiene Invariants
//! - Client X25519 keypairs are generated inside [`SecretBuffer`] pages via `veil-crypto`.
//! - Only the 32-byte public key is ever transmitted to the Orchestration Server.
//! - Private key scalars are NEVER written to disk in plaintext; they are sealed with
//!   AES-256-GCM under an Argon2id key derived from the user's passphrase, with
//!   domain-separated AAD binding `user_id`, `device_id`, and `public_key_b64`.
//! - All secret buffers (scalar, keypair, Argon2id key) are registered with a
//!   [`PurgeRegistry`] and scrubbed before returning.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use veil_core::{DeviceId, UserId};
use veil_crypto::{
    CipherSuite, ClientKeyPair, KdfParams, MemoryLockPolicy, PayloadKey, PurgeRegistry,
    SecretBuffer, X25519_PUBLIC_KEY_LEN, X25519_SECRET_KEY_LEN, X25519PublicKey, X25519SecretKey,
    decrypt_bytes, derive_master_key, encrypt_bytes, generate_symmetric_key,
};

use crate::error::CliError;
use crate::secret::SecretText;
use crate::session::write_secure_file_atomic;

/// Current on-disk encrypted device keystore schema version.
pub const KEYSTORE_FORMAT_VERSION: u16 = 1;

/// Salt length in bytes (256 bits) for per-device Argon2id keystore encryption.
pub const KEYSTORE_SALT_LEN: usize = 32;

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

/// Encrypted-at-rest local device X25519 keystore persisted at
/// `<config-dir>/devices/<device-id>.keystore.json` with `0o600` permissions.
///
/// Contains strictly public metadata, KDF parameters, and AEAD ciphertext —
/// NEVER raw private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedDeviceKeystore {
    /// Schema format version (`KEYSTORE_FORMAT_VERSION`).
    pub format_version: u16,
    /// Owning Veil account identifier bound into AEAD AAD.
    pub user_id: String,
    /// Validated Veil device identifier bound into AEAD AAD.
    pub device_id: String,
    /// Asymmetric algorithm identifier (`"x25519"`).
    pub algorithm: String,
    /// Standard Base64-encoded 32-byte X25519 public key (safe for server enrollment).
    pub public_key_b64: String,
    /// Argon2id KDF parameters and random salt protecting the encrypted private key.
    pub kdf: KeystoreKdfMetadata,
    /// AEAD cipher suite protecting `encrypted_private_key_b64`.
    pub cipher_suite: CipherSuite,
    /// Standard Base64-encoded `veil-crypto` AEAD stream sealing the 32-byte X25519 private scalar.
    pub encrypted_private_key_b64: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

impl EncryptedDeviceKeystore {
    /// Generates a fresh client X25519 keypair inside swap-pinned [`SecretBuffer`]
    /// pages via [`ClientKeyPair`], seals ONLY the private scalar under an Argon2id
    /// key derived from `passphrase`, purges all in-memory secrets, and returns the
    /// encrypted keystore (whose `public_key_b64` is ready for server registration).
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

        // Generate the 32-byte X25519 secret scalar directly inside swap-pinned memory.
        let scalar_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
        let keypair_scalar = scalar_buf.try_clone()?;
        let secret_key = X25519SecretKey::from_secret_buffer(keypair_scalar)?;
        let keypair = ClientKeyPair::from_secret_key(secret_key)?;
        let public_key = *keypair.public_key();

        // Register both the scalar buffer and ClientKeyPair with the PurgeRegistry so
        // any early exit or termination immediately scrubs the pinned pages.
        let scalar_handle = registry.register_secret(scalar_buf);
        let keypair_handle = registry.register_secret(keypair);

        let public_key_b64 = BASE64_STANDARD.encode(public_key.as_bytes());

        let mut salt = [0u8; KEYSTORE_SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let wrapping_secret = derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            MemoryLockPolicy::BestEffort,
        )?;
        let wrapping_key = PayloadKey::from_secret_buffer(wrapping_secret)?;
        let wrapping_key_handle = registry.register_secret(wrapping_key);

        let aad = keystore_aad(user_id.as_str(), device_id.as_str(), &public_key_b64);

        let ciphertext = scalar_handle.with_lock(|scalar| {
            let scalar_bytes = scalar.try_as_slice()?;
            wrapping_key_handle.with_lock(|key| {
                encrypt_bytes(CipherSuite::Aes256Gcm, key, aad.as_bytes(), scalar_bytes)
            })
        })?;

        // Scrub all private key and wrapping key pages immediately after sealing.
        scalar_handle.purge_now();
        keypair_handle.purge_now();
        wrapping_key_handle.purge_now();

        Ok(Self {
            format_version: KEYSTORE_FORMAT_VERSION,
            user_id: user_id.as_str().to_owned(),
            device_id: device_id.as_str().to_owned(),
            algorithm: "x25519".to_owned(),
            public_key_b64,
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

    /// Loads an encrypted device keystore from `path`.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let bytes = fs::read(path)?;
        let keystore: Self = serde_json::from_slice(&bytes).map_err(|_| {
            CliError::Serialization("encrypted device keystore file is malformed".to_owned())
        })?;
        if keystore.format_version != KEYSTORE_FORMAT_VERSION {
            return Err(CliError::Config(format!(
                "unsupported device keystore version {}",
                keystore.format_version
            )));
        }
        Ok(keystore)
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

    /// Unlocks this encrypted keystore using `passphrase`, returning the recovered
    /// swap-pinned [`ClientKeyPair`] and verifying its derived public key matches
    /// the authenticated `public_key_b64`.
    pub fn unlock(
        &self,
        passphrase: &SecretText,
        registry: &PurgeRegistry,
    ) -> Result<ClientKeyPair, CliError> {
        if self.kdf.algorithm != "argon2id" {
            return Err(CliError::Config(format!(
                "unsupported keystore KDF algorithm `{}`",
                self.kdf.algorithm
            )));
        }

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

        let wrapping_secret = derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            MemoryLockPolicy::BestEffort,
        )?;
        let wrapping_key = PayloadKey::from_secret_buffer(wrapping_secret)?;
        let wrapping_key_handle = registry.register_secret(wrapping_key);

        let aad = keystore_aad(&self.user_id, &self.device_id, &self.public_key_b64);
        let decrypted =
            wrapping_key_handle.with_lock(|key| decrypt_bytes(key, aad.as_bytes(), &ciphertext))?;
        wrapping_key_handle.purge_now();

        let decrypted_slice = decrypted.try_as_slice()?;
        if decrypted_slice.len() != X25519_SECRET_KEY_LEN {
            return Err(CliError::Config(format!(
                "decrypted keystore scalar length mismatch: expected {X25519_SECRET_KEY_LEN}, got {}",
                decrypted_slice.len()
            )));
        }

        let pinned_scalar =
            SecretBuffer::with_policy(decrypted_slice, MemoryLockPolicy::BestEffort)?;
        drop(decrypted);

        let secret_key = X25519SecretKey::from_secret_buffer(pinned_scalar)?;
        let keypair = ClientKeyPair::from_secret_key(secret_key)?;

        let expected_pubkey = self.public_key()?;
        if keypair.public_key().as_bytes() != expected_pubkey.as_bytes() {
            return Err(CliError::Config(
                "decrypted X25519 private key does not match stored public key".to_owned(),
            ));
        }

        Ok(keypair)
    }

    /// Returns the raw 32-byte public key bytes.
    pub fn public_key_bytes(&self) -> Result<[u8; X25519_PUBLIC_KEY_LEN], CliError> {
        Ok(*self.public_key()?.as_bytes())
    }
}

fn keystore_aad(user_id: &str, device_id: &str, public_key_b64: &str) -> String {
    format!(
        "veil-cli:device-keystore:v{KEYSTORE_FORMAT_VERSION}:{user_id}:{device_id}:{public_key_b64}"
    )
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use veil_crypto::CryptoError;

    use super::*;

    #[test]
    fn keystore_roundtrip_and_tamper_rejection() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("dev_test_01.keystore.json");
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_alice").unwrap();
        let device_id = DeviceId::new("dev_test_01").unwrap();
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
        ks.save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = EncryptedDeviceKeystore::load(&path).unwrap();
        let unlocked = loaded.unlock(&passphrase, &registry).unwrap();
        assert_eq!(
            BASE64_STANDARD.encode(unlocked.public_key().as_bytes()),
            loaded.public_key_b64
        );

        // Wrong passphrase must fail AEAD authentication.
        let wrong_err = loaded.unlock(&wrong_passphrase, &registry).unwrap_err();
        assert!(matches!(
            wrong_err,
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));

        // Transplanting keystore metadata to another device_id must fail AAD check.
        let mut tampered = loaded;
        tampered.device_id = "dev_other_99".to_owned();
        let tamper_err = tampered.unlock(&passphrase, &registry).unwrap_err();
        assert!(matches!(
            tamper_err,
            CliError::Crypto(CryptoError::AuthenticationFailed)
        ));
    }
}
