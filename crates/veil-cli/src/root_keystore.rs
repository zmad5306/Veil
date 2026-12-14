//! Ephemeral encrypted local account root signing keystore (`RSK_u`) persisted at
//! `<config-dir>/identities/<user_id>.root.keystore.json` (ADR-005 §3.1.2).
//!
//! # Security & Memory-Hygiene Invariants
//! - `RSK_u` is generated and decrypted strictly inside a swap-pinned [`Ed25519SigningKey`]
//!   ([`SecretBuffer`]) registered with a scoped [`PurgeRegistry`].
//! - Type-level enforcement via [`EncryptedAccountRootKeystore::with_unlocked_signing_key`]:
//!   unlocking takes a synchronous `FnOnce(&Ed25519SigningKey) -> Result<T, CliError>` closure
//!   and unconditionally purges the key handle + calls [`scrub_stack_frame`] before returning,
//!   preventing `RSK_u` from ever being held across an `.await` point or cached long-lived.
//! - Sealed at rest with Argon2id (default `KdfParams::owasp_recommended()` = 64 MiB / t=3 / p=1)
//!   and AES-256-GCM using the verbatim ADR-005 §3.1.2 AAD:
//!   `veil-cli:account-root-keystore:v1:{user_id}:{signature_algorithm}:{root_public_key_b64}`.
//! - Persisted atomically with `0o600` (Unix) / owner-only protected DACL (Windows) and read
//!   strictly with `O_NOFOLLOW` + bounded size checks.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use veil_core::UserId;
use veil_crypto::{
    CipherSuite, ED25519_SEED_LEN, Ed25519SigningKey, Ed25519VerifyingKey, KdfParams,
    MemoryLockPolicy, PayloadKey, PurgeRegistry, SecretBuffer, SigningAlgorithm,
    compute_identity_sas, constant_time_eq_digest, decode_recovery_key_bech32m,
    decrypt_bytes_with_policy, derive_master_key, derive_recovery_ed25519_key,
    encrypt_bytes_pinned, generate_recovery_key, inspect_header, scrub_stack_frame,
    sha256_hex_lower,
};

use crate::error::CliError;
use crate::keystore::KeystoreKdfMetadata;
use crate::secret::SecretText;
use crate::session::{
    ensure_secure_dir, read_secure_file_nofollow_bounded, write_secure_file_atomic,
};

/// Current on-disk encrypted account root keystore format version (ADR-005 §3.1.2).
pub const ROOT_KEYSTORE_FORMAT_VERSION: u16 = 1;

/// Salt length in bytes (256 bits) for Argon2id root keystore encryption.
pub const ROOT_KEYSTORE_SALT_LEN: usize = 32;

/// Hard upper bound on serialized root keystore JSON size read from disk.
const MAX_ROOT_KEYSTORE_FILE_BYTES: usize = 64 * 1024;

/// Ergonomic alias for downstream crates (e.g. `veil-desktop`).
pub type RootKeystore = EncryptedAccountRootKeystore;

/// Encrypted-at-rest local account root signing keystore persisted at
/// `<config-dir>/identities/<user_id>.root.keystore.json` (`0o600` / Windows owner DACL).
///
/// Contains strictly public metadata, Argon2id KDF parameters, and AES-256-GCM ciphertext —
/// NEVER raw `RSK_u` private key bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedAccountRootKeystore {
    /// Schema format version (MUST be `1`).
    pub format_version: u16,
    /// Owning Veil account identifier (`UserId`, bound into AEAD AAD).
    pub user_id: String,
    /// Root signing algorithm (`"ed25519"` in Phase 1; reserved `"ed25519-mldsa65"`).
    pub signature_algorithm: String,
    /// Standard Base64-encoded 32-byte Ed25519 root public key (`RPK_u`, bound into AEAD AAD).
    pub root_public_key_b64: String,
    /// Reserved Phase 2 ML-DSA-65 root public key (`None` iff `"ed25519"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signing_pk_b64: Option<String>,
    /// Argon2id KDF parameters and random salt protecting `encrypted_private_key_b64`.
    pub kdf: KeystoreKdfMetadata,
    /// AEAD cipher suite protecting `encrypted_private_key_b64` (MUST be `Aes256Gcm`).
    pub cipher_suite: CipherSuite,
    /// Standard Base64-encoded `veil-crypto` AEAD stream sealing the 32-byte `RSK_u` seed.
    pub encrypted_private_key_b64: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Computes the exact ADR-005 §3.1.2 AEAD AAD string:
/// `veil-cli:account-root-keystore:v1:{user_id}:{signature_algorithm}:{root_public_key_b64}`.
#[must_use]
fn root_keystore_v1_aad(
    user_id: &str,
    signature_algorithm: &str,
    root_public_key_b64: &str,
) -> String {
    format!(
        "veil-cli:account-root-keystore:v{ROOT_KEYSTORE_FORMAT_VERSION}:{user_id}:{signature_algorithm}:{root_public_key_b64}"
    )
}

impl EncryptedAccountRootKeystore {
    /// Validates all public metadata fields fail-closed and returns the parsed
    /// `(UserId, SigningAlgorithm, Ed25519VerifyingKey)`.
    pub fn validate_metadata(
        &self,
    ) -> Result<(UserId, SigningAlgorithm, Ed25519VerifyingKey), CliError> {
        if self.format_version != ROOT_KEYSTORE_FORMAT_VERSION {
            return Err(CliError::Config(format!(
                "unsupported account root keystore format_version {} (expected {ROOT_KEYSTORE_FORMAT_VERSION})",
                self.format_version
            )));
        }
        let user_id = UserId::new(&self.user_id)?;
        let sig_alg = SigningAlgorithm::from_str_name(&self.signature_algorithm)?;
        sig_alg.ensure_phase1_supported()?;
        if self.pq_signing_pk_b64.is_some() {
            return Err(CliError::Config(
                "pq_signing_pk_b64 must be absent when signature_algorithm is ed25519".to_owned(),
            ));
        }
        if self.kdf.algorithm != "argon2id" {
            return Err(CliError::Config(format!(
                "unsupported root keystore KDF algorithm `{}` (expected `argon2id`)",
                self.kdf.algorithm
            )));
        }
        let _ = KdfParams::new(
            self.kdf.memory_cost_kib,
            self.kdf.time_cost,
            self.kdf.parallelism,
        )?;
        let salt = BASE64_STANDARD
            .decode(self.kdf.salt_b64.trim())
            .map_err(|_| {
                CliError::Config("root keystore KDF salt is not valid Base64".to_owned())
            })?;
        if salt.len() < veil_crypto::MIN_KDF_SALT_LEN {
            return Err(CliError::Config(format!(
                "root keystore KDF salt length {} is below minimum {}",
                salt.len(),
                veil_crypto::MIN_KDF_SALT_LEN
            )));
        }
        if self.cipher_suite != CipherSuite::Aes256Gcm {
            return Err(CliError::Config(format!(
                "unsupported root keystore cipher suite `{}` (expected `aes-256-gcm`)",
                self.cipher_suite
            )));
        }
        let root_vk = self.root_verifying_key()?;
        Ok((user_id, sig_alg, root_vk))
    }

    /// Seals an existing swap-pinned [`Ed25519SigningKey`] (`RSK_u`) under Argon2id + AES-256-GCM
    /// with the exact ADR-005 §3.1.2 AAD, purging the derived wrapping key and scrubbing the stack
    /// unconditionally before returning.
    pub fn seal_from_signing_key(
        user_id: &UserId,
        signing_key: &Ed25519SigningKey,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        policy: MemoryLockPolicy,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        if passphrase.is_empty() {
            return Err(CliError::InvalidInput(
                "root identity keystore passphrase must not be empty".to_owned(),
            ));
        }

        let root_vk = signing_key.verifying_key()?;
        let signature_algorithm = SigningAlgorithm::Ed25519.as_str().to_owned();
        let root_public_key_b64 = BASE64_STANDARD.encode(root_vk.as_bytes());
        let aad =
            root_keystore_v1_aad(user_id.as_str(), &signature_algorithm, &root_public_key_b64);

        let mut salt = [0u8; ROOT_KEYSTORE_SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let derived = derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            policy,
        )?;
        let wrapping_key = PayloadKey::from_secret_buffer(derived)?;
        let wrapping_handle = registry.register_secret(wrapping_key);

        let ct_res = signing_key.with_seed_lock(|seed_arr| {
            wrapping_handle.with_lock(|key| {
                encrypt_bytes_pinned(CipherSuite::Aes256Gcm, key, aad.as_bytes(), seed_arr)
            })
        });
        wrapping_handle.purge_now();
        scrub_stack_frame();

        let encrypted_private_key = ct_res?;
        Ok(Self {
            format_version: ROOT_KEYSTORE_FORMAT_VERSION,
            user_id: user_id.as_str().to_owned(),
            signature_algorithm,
            root_public_key_b64,
            pq_signing_pk_b64: None,
            kdf: KeystoreKdfMetadata {
                algorithm: "argon2id".to_owned(),
                salt_b64: BASE64_STANDARD.encode(salt),
                memory_cost_kib: kdf_params.memory_cost_kib(),
                time_cost: kdf_params.time_cost(),
                parallelism: kdf_params.parallelism(),
            },
            cipher_suite: CipherSuite::Aes256Gcm,
            encrypted_private_key_b64: BASE64_STANDARD.encode(encrypted_private_key),
            created_at: Utc::now(),
        })
    }

    /// Generates a fresh random Ed25519 account root keypair (`RSK_u`), seals it under `passphrase`
    /// using [`MemoryLockPolicy::BestEffort`], and unconditionally purges the in-memory signing key
    /// before returning.
    pub fn generate_and_seal(
        user_id: &UserId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        Self::generate_and_seal_with_policy(
            user_id,
            passphrase,
            kdf_params,
            MemoryLockPolicy::BestEffort,
            registry,
        )
    }

    /// Generates a fresh random Ed25519 account root keypair (`RSK_u`) using `policy`, seals it
    /// under `passphrase`, and unconditionally purges the in-memory signing key before returning.
    pub fn generate_and_seal_with_policy(
        user_id: &UserId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        policy: MemoryLockPolicy,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        let signing_key = Ed25519SigningKey::generate(policy)?;
        let key_handle = registry.register_secret(signing_key);
        let seal_res = key_handle.with_lock(|rsk| {
            Self::seal_from_signing_key(user_id, rsk, passphrase, kdf_params, policy, registry)
        });
        key_handle.purge_now();
        scrub_stack_frame();
        seal_res
    }

    /// Generates a fresh 256-bit offline Recovery Key inside a swap-pinned [`SecretBuffer`]
    /// using [`MemoryLockPolicy::BestEffort`], deterministically derives `RSK_u` via ADR-005 §3.1.5
    /// HKDF, seals `RSK_u`, purges `RSK_u` unconditionally, and returns `(keystore, recovery_key)`.
    pub fn generate_with_recovery_key_and_seal(
        user_id: &UserId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        registry: &PurgeRegistry,
    ) -> Result<(Self, SecretBuffer), CliError> {
        Self::generate_with_recovery_key_and_seal_with_policy(
            user_id,
            passphrase,
            kdf_params,
            MemoryLockPolicy::BestEffort,
            registry,
        )
    }

    /// Generates a fresh 256-bit offline Recovery Key inside a swap-pinned [`SecretBuffer`]
    /// using `policy`, deterministically derives `RSK_u` via ADR-005 §3.1.5 HKDF, seals `RSK_u`,
    /// purges `RSK_u` unconditionally, and returns `(keystore, recovery_key)` so the caller can
    /// render the `veilrec1...` Bech32m paper key once and immediately purge `recovery_key`.
    pub fn generate_with_recovery_key_and_seal_with_policy(
        user_id: &UserId,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        policy: MemoryLockPolicy,
        registry: &PurgeRegistry,
    ) -> Result<(Self, SecretBuffer), CliError> {
        let recovery_key = generate_recovery_key(policy)?;
        let rsk = match derive_recovery_ed25519_key(&recovery_key, user_id.as_str(), policy) {
            Ok(key) => key,
            Err(err) => {
                drop(recovery_key);
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let rsk_handle = registry.register_secret(rsk);
        let seal_res = rsk_handle.with_lock(|key| {
            Self::seal_from_signing_key(user_id, key, passphrase, kdf_params, policy, registry)
        });
        rsk_handle.purge_now();
        scrub_stack_frame();
        let keystore = seal_res?;
        Ok((keystore, recovery_key))
    }

    /// Recovers `RSK_u` deterministically from a BIP-0350 Bech32m offline Recovery Key
    /// (`veilrec1...`) using [`MemoryLockPolicy::BestEffort`], seals it under `passphrase`, and
    /// unconditionally purges all secret buffers before returning.
    pub fn recover_from_recovery_key_and_seal(
        user_id: &UserId,
        recovery_key_bech32m: &SecretText,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        Self::recover_from_recovery_key_and_seal_with_policy(
            user_id,
            recovery_key_bech32m,
            passphrase,
            kdf_params,
            MemoryLockPolicy::BestEffort,
            registry,
        )
    }

    /// Recovers `RSK_u` deterministically from a BIP-0350 Bech32m offline Recovery Key
    /// (`veilrec1...`) using `policy`, seals it under `passphrase`, and unconditionally purges all
    /// secret buffers before returning.
    pub fn recover_from_recovery_key_and_seal_with_policy(
        user_id: &UserId,
        recovery_key_bech32m: &SecretText,
        passphrase: &SecretText,
        kdf_params: KdfParams,
        policy: MemoryLockPolicy,
        registry: &PurgeRegistry,
    ) -> Result<Self, CliError> {
        let recovery_key =
            decode_recovery_key_bech32m(recovery_key_bech32m.expose_secret().trim(), policy)?;
        let recovery_handle = registry.register_secret(recovery_key);
        let rsk_res = recovery_handle
            .with_lock(|rec_buf| derive_recovery_ed25519_key(rec_buf, user_id.as_str(), policy));
        recovery_handle.purge_now();

        let rsk = match rsk_res {
            Ok(key) => key,
            Err(err) => {
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let rsk_handle = registry.register_secret(rsk);
        let seal_res = rsk_handle.with_lock(|key| {
            Self::seal_from_signing_key(user_id, key, passphrase, kdf_params, policy, registry)
        });
        rsk_handle.purge_now();
        scrub_stack_frame();
        seal_res
    }

    /// Ephemerally unseals `RSK_u` into a swap-pinned [`Ed25519SigningKey`], verifies its derived
    /// public key matches `self.root_public_key_b64` in constant time, executes the synchronous
    /// closure `f(&rsk)`, and **unconditionally** purges `RSK_u` + calls [`scrub_stack_frame`]
    /// on BOTH `Ok` and `Err` before returning.
    ///
    /// Because `f` is synchronous (`FnOnce`, not `async`) and `Ed25519SigningKey` is never
    /// returned, `RSK_u` can never be held across an `.await` point or cached long-lived.
    pub fn with_unlocked_signing_key<T, F>(
        &self,
        passphrase: &SecretText,
        policy: MemoryLockPolicy,
        registry: &PurgeRegistry,
        f: F,
    ) -> Result<T, CliError>
    where
        F: FnOnce(&Ed25519SigningKey) -> Result<T, CliError>,
    {
        if passphrase.is_empty() {
            return Err(CliError::InvalidInput(
                "root identity keystore passphrase must not be empty".to_owned(),
            ));
        }

        let (_uid, _alg, expected_vk) = self.validate_metadata()?;
        let salt = BASE64_STANDARD
            .decode(self.kdf.salt_b64.trim())
            .map_err(|_| {
                CliError::Config("root keystore KDF salt is not valid Base64".to_owned())
            })?;
        let kdf_params = KdfParams::new(
            self.kdf.memory_cost_kib,
            self.kdf.time_cost,
            self.kdf.parallelism,
        )?;
        let ciphertext = BASE64_STANDARD
            .decode(self.encrypted_private_key_b64.trim())
            .map_err(|_| {
                CliError::Config(
                    "root keystore encrypted_private_key_b64 is not valid Base64".to_owned(),
                )
            })?;

        let header = inspect_header(&ciphertext)?;
        if header.cipher_suite != self.cipher_suite {
            return Err(CliError::Config(
                "root keystore ciphertext header cipher suite does not match metadata".to_owned(),
            ));
        }

        let aad = root_keystore_v1_aad(
            &self.user_id,
            &self.signature_algorithm,
            &self.root_public_key_b64,
        );

        let derived = derive_master_key(
            passphrase.expose_secret().as_bytes(),
            &salt,
            &kdf_params,
            policy,
        )?;
        let wrapping_key = PayloadKey::from_secret_buffer(derived)?;
        let wrapping_handle = registry.register_secret(wrapping_key);

        let decrypted_res = wrapping_handle
            .with_lock(|key| decrypt_bytes_with_policy(key, aad.as_bytes(), &ciphertext, policy));
        wrapping_handle.purge_now();

        let decrypted = match decrypted_res {
            Ok(buf) => buf,
            Err(err) => {
                scrub_stack_frame();
                return Err(err.into());
            }
        };

        let seed_len = match decrypted.try_as_slice() {
            Ok(slice) => slice.len(),
            Err(err) => {
                drop(decrypted);
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        if seed_len != ED25519_SEED_LEN {
            drop(decrypted);
            scrub_stack_frame();
            return Err(CliError::Config(format!(
                "decrypted account root keystore seed length mismatch: expected {ED25519_SEED_LEN}, got {seed_len}"
            )));
        }

        let signing_key = match Ed25519SigningKey::from_secret_buffer(decrypted) {
            Ok(key) => key,
            Err(err) => {
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let key_handle = registry.register_secret(signing_key);

        let op_res = key_handle.with_lock(|rsk| {
            let derived_vk = rsk.verifying_key()?;
            if !constant_time_eq_digest(derived_vk.as_bytes(), expected_vk.as_bytes()) {
                return Err(CliError::Config(
                    "decrypted account root signing key does not match keystore public key metadata"
                        .to_owned(),
                ));
            }
            f(rsk)
        });

        key_handle.purge_now();
        scrub_stack_frame();
        op_res
    }

    /// Atomically persists this encrypted root keystore with owner-only `0o600` permissions
    /// (Unix) / protected owner DACL (Windows).
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        let _ = self.validate_metadata()?;
        if let Some(parent) = path.parent() {
            ensure_secure_dir(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| {
            CliError::Serialization("failed to encode account root keystore".to_owned())
        })?;
        write_secure_file_atomic(path, &bytes)
    }

    /// Loads an existing encrypted account root keystore if present, opening with `O_NOFOLLOW`
    /// and validating all public metadata fields fail-closed.
    pub fn load_optional(path: &Path) -> Result<Option<Self>, CliError> {
        let Some(raw) = read_secure_file_nofollow_bounded(path, MAX_ROOT_KEYSTORE_FILE_BYTES)?
        else {
            return Ok(None);
        };
        let keystore: Self = serde_json::from_slice(raw.as_slice()).map_err(|_| {
            CliError::Serialization("account root keystore file is malformed".to_owned())
        })?;
        let _ = keystore.validate_metadata()?;
        Ok(Some(keystore))
    }

    /// Loads an encrypted account root keystore, failing closed with [`CliError::Config`] if absent.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        Self::load_optional(path)?.ok_or_else(|| {
            CliError::Config(format!(
                "local encrypted account root keystore not found at `{}`; run `veil identity init` or `veil identity recover`",
                path.display()
            ))
        })
    }

    /// Decodes and validates this keystore's 32-byte Ed25519 root public key (`RPK_u`).
    pub fn root_verifying_key(&self) -> Result<Ed25519VerifyingKey, CliError> {
        let decoded = BASE64_STANDARD
            .decode(self.root_public_key_b64.trim())
            .map_err(|_| {
                CliError::Config("root keystore root_public_key_b64 is not valid Base64".to_owned())
            })?;
        Ok(Ed25519VerifyingKey::try_from_slice(&decoded)?)
    }

    /// Computes the canonical 64-char lowercase hex SHA-256 fingerprint of `RPK_u`.
    pub fn root_fingerprint_sha256_hex(&self) -> Result<String, CliError> {
        let vk = self.root_verifying_key()?;
        Ok(sha256_hex_lower(vk.as_bytes()))
    }

    /// Computes the ADR-005 §3.1.4 8×4 Base32 Identity SAS binding `(user_id, sig_alg, RPK_u)`.
    pub fn identity_sas(&self) -> Result<String, CliError> {
        let (uid, sig_alg, vk) = self.validate_metadata()?;
        Ok(compute_identity_sas(uid.as_str(), sig_alg, vk.as_bytes())?)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;

    use tempfile::tempdir;
    use veil_crypto::encode_recovery_key_bech32m;

    use super::*;
    use crate::session::SessionStore;

    fn fast_kdf() -> KdfParams {
        KdfParams::new(1024, 1, 1).unwrap()
    }

    #[test]
    fn root_keystore_roundtrip_aad_tamper_wrong_passphrase_and_immediate_purge() {
        let tmp = tempdir().unwrap();
        let store = SessionStore::new(tmp.path().join("cfg"));
        let uid = UserId::new("usr_alice").unwrap();
        let path = store.root_keystore_path(&uid);
        let registry = PurgeRegistry::new();
        let pw = SecretText::new("correct-root-passphrase-123");

        let ks = EncryptedAccountRootKeystore::generate_and_seal(&uid, &pw, fast_kdf(), &registry)
            .unwrap();
        ks.save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = EncryptedAccountRootKeystore::load(&path).unwrap();
        assert_eq!(loaded.format_version, 1);
        assert_eq!(loaded.user_id, "usr_alice");
        assert_eq!(loaded.signature_algorithm, "ed25519");
        assert_eq!(loaded.root_fingerprint_sha256_hex().unwrap().len(), 64);
        assert_eq!(loaded.identity_sas().unwrap().len(), 39);

        // Sign a message ephemerally and verify strict signature.
        let sig = loaded
            .with_unlocked_signing_key(&pw, MemoryLockPolicy::BestEffort, &registry, |rsk| {
                Ok(rsk.sign(b"test-roster-transcript")?)
            })
            .unwrap();
        loaded
            .root_verifying_key()
            .unwrap()
            .verify_strict(b"test-roster-transcript", &sig)
            .unwrap();

        // Wrong passphrase must fail closed.
        let wrong_pw = SecretText::new("wrong-passphrase");
        assert!(
            loaded
                .with_unlocked_signing_key(
                    &wrong_pw,
                    MemoryLockPolicy::BestEffort,
                    &registry,
                    |_| Ok(()),
                )
                .is_err()
        );

        // Closure error must propagate cleanly while still purging RSK_u.
        let err = loaded
            .with_unlocked_signing_key(&pw, MemoryLockPolicy::BestEffort, &registry, |_| {
                Err::<(), _>(CliError::InvalidInput("intentional failure".to_owned()))
            })
            .unwrap_err();
        assert!(matches!(err, CliError::InvalidInput(_)));

        // Exact §3.1.2 AAD tamper tests: mutating user_id or root_public_key_b64 must fail AEAD auth.
        let mut tampered_uid = loaded.clone();
        tampered_uid.user_id = "usr_mallory".to_owned();
        assert!(
            tampered_uid
                .with_unlocked_signing_key(&pw, MemoryLockPolicy::BestEffort, &registry, |_| Ok(()))
                .is_err()
        );

        let other_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let mut tampered_pk = loaded.clone();
        tampered_pk.root_public_key_b64 =
            BASE64_STANDARD.encode(other_rsk.verifying_key().unwrap().as_bytes());
        assert!(
            tampered_pk
                .with_unlocked_signing_key(&pw, MemoryLockPolicy::BestEffort, &registry, |_| Ok(()))
                .is_err()
        );
    }

    #[test]
    fn root_keystore_recovery_key_bech32m_derives_identical_rpk() {
        let uid = UserId::new("usr_bob").unwrap();
        let registry = PurgeRegistry::new();
        let pw1 = SecretText::new("passphrase-alpha");
        let pw2 = SecretText::new("passphrase-beta");

        let (ks1, rec_key) = EncryptedAccountRootKeystore::generate_with_recovery_key_and_seal(
            &uid,
            &pw1,
            fast_kdf(),
            &registry,
        )
        .unwrap();
        let bech32m = encode_recovery_key_bech32m(&rec_key).unwrap();
        drop(rec_key);
        assert_eq!(bech32m.len(), veil_crypto::RECOVERY_KEY_BECH32M_LEN);

        let rec_text = SecretText::new(bech32m.as_str());
        let ks2 = EncryptedAccountRootKeystore::recover_from_recovery_key_and_seal(
            &uid,
            &rec_text,
            &pw2,
            fast_kdf(),
            &registry,
        )
        .unwrap();

        assert_eq!(ks1.root_public_key_b64, ks2.root_public_key_b64);
        assert_eq!(
            ks1.root_fingerprint_sha256_hex().unwrap(),
            ks2.root_fingerprint_sha256_hex().unwrap()
        );
        assert_eq!(ks1.identity_sas().unwrap(), ks2.identity_sas().unwrap());
    }

    #[test]
    fn root_keystore_rejects_path_traversal_and_symlinks() {
        let tmp = tempdir().unwrap();
        let store = SessionStore::new(tmp.path().join("cfg"));
        assert!(store.root_keystore_path_str("../etc/passwd").is_err());
        assert!(store.root_keystore_path_str("usr/alice").is_err());
        assert!(store.root_keystore_path_str("..").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            ensure_secure_dir(&store.identities_dir()).unwrap();
            let decoy = tmp.path().join("decoy.json");
            fs::write(&decoy, b"{}").unwrap();
            let uid = UserId::new("usr_symlink").unwrap();
            let link_path = store.root_keystore_path(&uid);
            symlink(&decoy, &link_path).unwrap();
            assert!(matches!(
                EncryptedAccountRootKeystore::load_optional(&link_path),
                Err(CliError::Config(_))
            ));
        }
    }
}
