//! Client-side key derivation and asymmetric key envelope wrapping/unwrapping.
//!
//! # Zero-Knowledge Key Hierarchy (HLR §1, §3, §4)
//! - Client master keys are derived locally from user credentials via **Argon2id**
//!   ([`derive_master_key`]) directly into swap-pinned [`SecretBuffer`] pages.
//! - Domain-separated subkeys and deterministic device identity keys are derived via
//!   **HKDF-SHA256** ([`derive_subkey`], [`ClientKeyPair::derive_from_master_key`]).
//! - Asymmetric key agreement uses **X25519** ephemeral-static ECDH with contributory
//!   point validation, **HKDF-SHA256** KEM context binding (both ephemeral and recipient
//!   public keys), and **AES-256-GCM** or **ChaCha20-Poly1305** authenticated key wrapping
//!   with canonical Associated Data (AAD) header + context binding.
//! - Secret key types ([`X25519SecretKey`], [`ClientKeyPair`], [`SecretBuffer`]) never
//!   implement `Serialize` and never leave the client in plaintext; only opaque
//!   [`X25519PublicKey`], [`WrappedKeyEnvelope`], [`WorkspaceKeyEnvelope`],
//!   [`FileKeyEnvelope`], and [`WorkspaceFileKeyEnvelope`] structures are serializable
//!   for transmission to the Orchestration Server.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::ChaCha20Poly1305;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{CipherSuite, ENVELOPE_FORMAT_VERSION, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::error::CryptoError;
use crate::memory::{MemoryLockPolicy, Purgeable, SecretBuffer};

/// Current wire/schema version for key-wrapping envelopes.
pub const KEY_ENVELOPE_VERSION: u16 = ENVELOPE_FORMAT_VERSION;

/// Length in bytes of an X25519 public key.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an X25519 secret scalar.
pub const X25519_SECRET_KEY_LEN: usize = 32;

/// Length in bytes of an ML-KEM-768 encapsulation (public) key (NIST FIPS 203).
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = ml_kem_768::EK_LEN;

/// Length in bytes of an ML-KEM-768 ciphertext (NIST FIPS 203).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = ml_kem_768::CT_LEN;

/// Length in bytes of an ML-KEM-768 `(d || z)` key-generation seed (NIST FIPS 203 §7.1).
pub const ML_KEM_768_SEED_LEN: usize = 64;

/// Length in bytes of an ML-KEM-768 shared secret (NIST FIPS 203).
pub const ML_KEM_768_SHARED_SECRET_LEN: usize = fips203::SSK_LEN;

/// Total byte length of Keystore v3's single swap-pinned `SecretBuffer` plaintext layout:
/// `[0..32]` X25519 scalar || `[32..96]` ML-KEM-768 `(d || z)` seed || `[96..128]` Ed25519 seed.
pub const PACKED_V3_KEYSTORE_PLAINTEXT_LEN: usize =
    X25519_SECRET_KEY_LEN + ML_KEM_768_SEED_LEN + crate::signing::ED25519_SEED_LEN;

/// Minimum salt length in bytes (128 bits) required for Argon2id master key derivation.
pub const MIN_KDF_SALT_LEN: usize = 16;

/// Maximum HKDF-SHA256 output length in bytes (`255 * 32 = 8160`).
pub const MAX_HKDF_OUTPUT_LEN: usize = 255 * 32;

/// Maximum number of historical `WKEK` chain links allowed in a single resolution or manifest.
pub const MAX_WORKSPACE_KEY_CHAIN_LINKS: usize = 1024;

const CLIENT_KEYPAIR_HKDF_SALT: &[u8] = b"veil-v1-client-x25519-salt";
const CLIENT_KEYPAIR_HKDF_LABEL: &[u8] = b"veil-v1-client-x25519-keypair";
const HYBRID_CLIENT_X25519_HKDF_SALT: &[u8] = b"veil-v1-client-hybrid-x25519-salt";
const HYBRID_CLIENT_X25519_HKDF_LABEL: &[u8] = b"veil-v1-client-hybrid-x25519-keypair";
const HYBRID_CLIENT_MLKEM_HKDF_SALT: &[u8] = b"veil-v1-client-hybrid-mlkem768-salt";
const HYBRID_CLIENT_MLKEM_HKDF_LABEL: &[u8] = b"veil-v1-client-hybrid-mlkem768-seed";
const KEM_HKDF_SALT: &[u8] = b"veil-v1-x25519-kem-salt";
const KEM_HKDF_LABEL: &[u8] = b"veil-v1-x25519-kem-wrap";
const HYBRID_KEM_HKDF_SALT: &[u8] = b"veil-v1-hybrid-x25519-mlkem768-kem-salt";
const HYBRID_KEM_HKDF_LABEL: &[u8] = b"veil-v1-hybrid-x25519-mlkem768-kem-wrap";
const ENVELOPE_AAD_DOMAIN: &[u8] = b"veil-v1-wrapped-key-envelope-aad";
const WORKSPACE_AAD_DOMAIN: &[u8] = b"veil-v1-workspace-key-envelope";
const FILE_AAD_DOMAIN: &[u8] = b"veil-v1-file-key-envelope";
const WORKSPACE_FILE_WRAP_DOMAIN: &[u8] = b"veil-v1-workspace-wrapped-file-key";
const WORKSPACE_KEY_CHAIN_WRAP_DOMAIN: &[u8] = b"veil-v1-workspace-key-chain-link";

/// Validated Argon2id parameters for client-side master key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (default: `65_536` = 64 MiB).
    memory_cost_kib: u32,
    /// Number of iterations / passes over memory (default: `3`).
    time_cost: u32,
    /// Degree of parallelism / lanes (default: `1`).
    parallelism: u32,
}

impl KdfParams {
    /// Validates and constructs custom Argon2id parameters.
    pub fn new(
        memory_cost_kib: u32,
        time_cost: u32,
        parallelism: u32,
    ) -> Result<Self, CryptoError> {
        Params::new(memory_cost_kib, time_cost, parallelism, Some(KEY_LEN)).map_err(|err| {
            CryptoError::KeyDerivationFailed(format!("invalid Argon2id parameters: {err}"))
        })?;
        Ok(Self {
            memory_cost_kib,
            time_cost,
            parallelism,
        })
    }

    /// OWASP-recommended Argon2id production parameters (64 MiB RAM, 3 iterations, 1 lane).
    #[must_use]
    pub const fn owasp_recommended() -> Self {
        Self {
            memory_cost_kib: 65_536,
            time_cost: 3,
            parallelism: 1,
        }
    }

    /// Returns the configured memory cost in KiB.
    #[must_use]
    pub const fn memory_cost_kib(&self) -> u32 {
        self.memory_cost_kib
    }

    /// Returns the configured iteration count (`t_cost`).
    #[must_use]
    pub const fn time_cost(&self) -> u32 {
        self.time_cost
    }

    /// Returns the configured parallelism degree (`p_cost`).
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        self.parallelism
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::owasp_recommended()
    }
}

/// Derives a 256-bit client master key from `passphrase` and `salt` via Argon2id
/// directly into a swap-pinned [`SecretBuffer`].
pub fn derive_master_key(
    passphrase: &[u8],
    salt: &[u8],
    params: &KdfParams,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::KeyDerivationFailed(
            "passphrase must not be empty".to_owned(),
        ));
    }
    if salt.len() < MIN_KDF_SALT_LEN {
        return Err(CryptoError::KeyDerivationFailed(format!(
            "salt must be at least {MIN_KDF_SALT_LEN} bytes, got {}",
            salt.len()
        )));
    }

    let argon_params = Params::new(
        params.memory_cost_kib,
        params.time_cost,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| {
        CryptoError::KeyDerivationFailed(format!("invalid Argon2id parameters: {err}"))
    })?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut master_key = SecretBuffer::zeroed(KEY_LEN, policy)?;
    argon2
        .hash_password_into(passphrase, salt, master_key.as_mut_slice())
        .map_err(|err| CryptoError::KeyDerivationFailed(format!("Argon2id failed: {err}")))?;
    Ok(master_key)
}

/// Overwrites a 4 KiB stack frame with zeroes to scrub transient cryptographic intermediates
/// (such as expanded FIPS 203 ML-KEM-768 decapsulation keys, Ed25519 SHA-512 scalars, and
/// HKDF/HMAC state) from the active call stack immediately after sensitive operations return.
#[inline(never)]
pub fn scrub_stack_frame() {
    let mut scratch = [0u8; 4096];
    scratch.zeroize();
    std::hint::black_box(&scratch);
}

#[inline(never)]
fn hkdf_sha256_extract_and_expand(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    output: &mut [u8],
) -> Result<(), hkdf::InvalidLength> {
    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(salt, ikm);
    let res = hkdf.expand(info, output);
    prk.as_mut_slice().zeroize();
    res
}

/// Runs HKDF-SHA256 extract + expand directly into `output`, zeroizing the intermediate PRK
/// and scrubbing the callee stack frame (including internal `SimpleHmac<Sha256>` state)
/// immediately before returning.
pub(crate) fn hkdf_sha256_into(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    output: &mut [u8],
) -> Result<(), CryptoError> {
    if ikm.is_empty() {
        return Err(CryptoError::KeyDerivationFailed(
            "input key material must not be empty".to_owned(),
        ));
    }
    if output.is_empty() || output.len() > MAX_HKDF_OUTPUT_LEN {
        return Err(CryptoError::KeyDerivationFailed(format!(
            "HKDF output length {} is out of range 1..={MAX_HKDF_OUTPUT_LEN}",
            output.len()
        )));
    }

    let expand_res = hkdf_sha256_extract_and_expand(ikm, salt, info, output);
    scrub_stack_frame();
    expand_res.map_err(|_| {
        CryptoError::KeyDerivationFailed("HKDF-SHA256 expand rejected output length".to_owned())
    })
}

/// Validates that a 32-byte X25519 public key is not a Curve25519 low-order (non-contributory)
/// point (including the identity point `[0u8; 32]` and all 8-torsion curve/twist points).
pub fn validate_x25519_public_key_contributory(
    bytes: &[u8; X25519_PUBLIC_KEY_LEN],
) -> Result<(), CryptoError> {
    // Clamped scalar derived from a fixed constant is a non-zero multiple of 8 that is not a
    // multiple of the Curve25519 prime subgroup order L or twist prime order L_t; therefore
    // DH(scalar, pk) yields the all-zero point iff pk has low order dividing 8.
    let probe = x25519_dalek::StaticSecret::from([0x09u8; 32]);
    let peer = x25519_dalek::PublicKey::from(*bytes);
    if !probe.diffie_hellman(&peer).was_contributory() {
        return Err(CryptoError::InvalidPublicKey(
            "X25519 public key is a non-contributory low-order Curve25519 point".to_owned(),
        ));
    }
    Ok(())
}

/// Derives a domain-separated subkey of `output_len` bytes from `input_key_material`
/// using HKDF-SHA256 directly into a swap-pinned [`SecretBuffer`].
pub fn derive_subkey(
    input_key_material: &SecretBuffer,
    salt: Option<&[u8]>,
    info: &[u8],
    output_len: usize,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    input_key_material.with_lock(|ikm_slice| {
        if ikm_slice.is_empty() {
            return Err(CryptoError::KeyDerivationFailed(
                "input key material must not be empty".to_owned(),
            ));
        }
        if output_len == 0 || output_len > MAX_HKDF_OUTPUT_LEN {
            return Err(CryptoError::KeyDerivationFailed(format!(
                "HKDF output length {output_len} is out of range 1..={MAX_HKDF_OUTPUT_LEN}"
            )));
        }

        let mut derived = SecretBuffer::zeroed(output_len, policy)?;
        hkdf_sha256_into(ikm_slice, salt, info, derived.as_mut_slice())?;
        Ok(derived)
    })
}

/// Generates a fresh 256-bit (`KEY_LEN`) cryptographically random symmetric key
/// (suitable as a workspace key or per-file DEK) directly inside a pinned [`SecretBuffer`].
pub fn generate_symmetric_key(policy: MemoryLockPolicy) -> Result<SecretBuffer, CryptoError> {
    let mut key = SecretBuffer::zeroed(KEY_LEN, policy)?;
    OsRng.fill_bytes(key.as_mut_slice());
    Ok(key)
}

/// Client or device X25519 public key safe for registration with the Orchestration Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct X25519PublicKey([u8; X25519_PUBLIC_KEY_LEN]);

impl X25519PublicKey {
    /// Wraps a 32-byte X25519 public key array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; X25519_PUBLIC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses an [`X25519PublicKey`] from a byte slice, rejecting non-32-byte inputs.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; X25519_PUBLIC_KEY_LEN] = slice.try_into().map_err(|_| {
            CryptoError::InvalidPublicKey(format!(
                "expected {X25519_PUBLIC_KEY_LEN}-byte X25519 public key, got {} bytes",
                slice.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// Returns the raw 32-byte X25519 public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_PUBLIC_KEY_LEN] {
        &self.0
    }
}

/// Client X25519 private key stored inside a swap-pinned [`SecretBuffer`].
///
/// Intentionally omits `Serialize` and `Clone` so private key scalars cannot be
/// accidentally serialized into server requests or duplicated onto unpinned heap memory.
pub struct X25519SecretKey {
    scalar: SecretBuffer,
}

impl X25519SecretKey {
    /// Generates a fresh random [`X25519SecretKey`] via the OS CSPRNG inside pinned memory.
    pub fn generate(policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let mut scalar = SecretBuffer::zeroed(X25519_SECRET_KEY_LEN, policy)?;
        OsRng.fill_bytes(scalar.as_mut_slice());
        Ok(Self { scalar })
    }

    /// Constructs an [`X25519SecretKey`] from an existing 32-byte [`SecretBuffer`].
    pub fn from_secret_buffer(scalar: SecretBuffer) -> Result<Self, CryptoError> {
        let _ = scalar.try_as_array::<X25519_SECRET_KEY_LEN>()?;
        Ok(Self { scalar })
    }

    /// Clones this secret key into a separate page-isolated [`X25519SecretKey`].
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        Ok(Self {
            scalar: self.scalar.try_clone()?,
        })
    }

    /// Computes the corresponding [`X25519PublicKey`].
    pub fn public_key(&self) -> Result<X25519PublicKey, CryptoError> {
        let raw = self.scalar.try_as_array::<X25519_SECRET_KEY_LEN>()?;
        Ok(derive_x25519_public_key_from_scalar(raw))
    }

    /// Performs contributory X25519 Diffie-Hellman key agreement, storing the 32-byte
    /// shared secret inside a swap-pinned [`SecretBuffer`] and rejecting low-order points.
    fn diffie_hellman(
        &self,
        peer_public: &X25519PublicKey,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        let raw = self.scalar.try_as_array::<X25519_SECRET_KEY_LEN>()?;
        x25519_diffie_hellman_from_scalar(raw, peer_public, policy)
    }

    /// Returns `true` if the backing private key page is pinned in physical RAM.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.scalar.is_locked()
    }

    /// Returns the [`MemoryLockPolicy`] governing this private key.
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.scalar.policy()
    }

    /// Returns `true` if the private key has been purged.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.scalar.is_purged()
    }

    /// Immediately overwrites and unlocks the private key backing pages.
    pub fn purge(&mut self) {
        self.scalar.purge();
    }
}

impl Zeroize for X25519SecretKey {
    fn zeroize(&mut self) {
        self.scalar.zeroize();
    }
}

impl ZeroizeOnDrop for X25519SecretKey {}

impl Purgeable for X25519SecretKey {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl ConstantTimeEq for X25519SecretKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.scalar.ct_eq(&other.scalar)
    }
}

impl PartialEq for X25519SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for X25519SecretKey {}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "X25519SecretKey([REDACTED; locked={}, purged={}])",
            self.is_locked(),
            self.is_purged()
        )
    }
}

/// Derives an [`X25519PublicKey`] directly from a 32-byte X25519 secret scalar slice
/// (such as `[0..32]` of Keystore v3's 128-byte [`SecretBuffer`]) without allocating
/// additional pinned pages, immediately zeroizing transient stack copies and scrubbing
/// the call stack frame.
#[inline(never)]
#[must_use]
pub fn derive_x25519_public_key_from_scalar(
    scalar: &[u8; X25519_SECRET_KEY_LEN],
) -> X25519PublicKey {
    let pk_bytes = {
        let mut raw = *scalar;
        let secret = StaticSecret::from(raw);
        raw.zeroize();
        let pubkey = DalekPublicKey::from(&secret);
        drop(secret);
        pubkey.to_bytes()
    };
    scrub_stack_frame();
    X25519PublicKey::from_bytes(pk_bytes)
}

/// Performs contributory X25519 Diffie-Hellman directly from a 32-byte scalar slice
/// without splitting or copying a packed [`SecretBuffer`], zeroizing transient stack
/// copies and scrubbing the call stack frame before returning.
#[inline(never)]
fn x25519_diffie_hellman_from_scalar(
    scalar: &[u8; X25519_SECRET_KEY_LEN],
    peer_public: &X25519PublicKey,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let res = {
        let mut raw = *scalar;
        let secret = StaticSecret::from(raw);
        raw.zeroize();

        let peer = DalekPublicKey::from(*peer_public.as_bytes());
        let shared = secret.diffie_hellman(&peer);
        drop(secret);
        if shared.was_contributory() {
            SecretBuffer::with_policy(shared.as_bytes(), policy)
        } else {
            Err(CryptoError::InvalidPublicKey(
                "peer X25519 public key produced a non-contributory shared secret".to_owned(),
            ))
        }
    };
    scrub_stack_frame();
    res
}

/// Client asymmetric X25519 keypair keeping the private key in swap-pinned memory
/// while exposing the public key for Orchestration Server registration.
pub struct ClientKeyPair {
    secret_key: X25519SecretKey,
    public_key: X25519PublicKey,
}

impl ClientKeyPair {
    /// Generates a fresh random [`ClientKeyPair`] using the OS CSPRNG.
    pub fn generate(policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let secret_key = X25519SecretKey::generate(policy)?;
        let public_key = secret_key.public_key()?;
        Ok(Self {
            secret_key,
            public_key,
        })
    }

    /// Deterministically derives a device/identity [`ClientKeyPair`] from a client
    /// `master_key` and `device_context` via domain-separated HKDF-SHA256.
    pub fn derive_from_master_key(
        master_key: &SecretBuffer,
        device_context: &[u8],
        policy: MemoryLockPolicy,
    ) -> Result<Self, CryptoError> {
        let mut info =
            Vec::with_capacity(CLIENT_KEYPAIR_HKDF_LABEL.len() + 8 + device_context.len());
        info.extend_from_slice(CLIENT_KEYPAIR_HKDF_LABEL);
        append_len_prefixed(&mut info, device_context);

        let scalar_buf = derive_subkey(
            master_key,
            Some(CLIENT_KEYPAIR_HKDF_SALT),
            &info,
            X25519_SECRET_KEY_LEN,
            policy,
        )?;
        let secret_key = X25519SecretKey::from_secret_buffer(scalar_buf)?;
        let public_key = secret_key.public_key()?;
        Ok(Self {
            secret_key,
            public_key,
        })
    }

    /// Reconstructs a [`ClientKeyPair`] from an [`X25519SecretKey`].
    pub fn from_secret_key(secret_key: X25519SecretKey) -> Result<Self, CryptoError> {
        let public_key = secret_key.public_key()?;
        Ok(Self {
            secret_key,
            public_key,
        })
    }

    /// Returns the public key safe for server registration and key-wrapping requests.
    #[must_use]
    pub const fn public_key(&self) -> &X25519PublicKey {
        &self.public_key
    }

    /// Borrows the swap-pinned private key for local envelope unwrapping.
    #[must_use]
    pub const fn secret_key(&self) -> &X25519SecretKey {
        &self.secret_key
    }

    /// Returns `true` if the underlying private key pages are pinned in RAM.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.secret_key.is_locked()
    }

    /// Returns the [`MemoryLockPolicy`] governing the underlying private key.
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.secret_key.policy()
    }

    /// Returns `true` if the private key has been explicitly purged.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.secret_key.is_purged()
    }

    /// Immediately overwrites and unlocks the private key while zeroing the cached public bytes.
    pub fn purge(&mut self) {
        self.secret_key.purge();
        self.public_key.0.zeroize();
    }
}

impl Zeroize for ClientKeyPair {
    fn zeroize(&mut self) {
        self.secret_key.zeroize();
        self.public_key.0.zeroize();
    }
}

impl Drop for ClientKeyPair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ClientKeyPair {}

impl Purgeable for ClientKeyPair {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl fmt::Debug for ClientKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKeyPair")
            .field("public_key", &self.public_key)
            .field("secret_key", &self.secret_key)
            .finish()
    }
}

/// Validated ML-KEM-768 encapsulation (public) key (NIST FIPS 203, exact 1,184 bytes).
///
/// Construction and deserialization enforce FIPS 203 §7.2 encapsulation-key validation
/// via [`fips203::ml_kem_768::EncapsKey::try_from_bytes`], rejecting malformed lengths
/// and non-canonical 12-bit polynomial coefficients `>= q = 3329`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlKem768PublicKey([u8; ML_KEM_768_PUBLIC_KEY_LEN]);

impl MlKem768PublicKey {
    /// Validates and wraps a 1,184-byte ML-KEM-768 encapsulation key per FIPS 203 §7.2.
    pub fn try_from_bytes(bytes: [u8; ML_KEM_768_PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        let _ek = ml_kem_768::EncapsKey::try_from_bytes(bytes).map_err(|err| {
            CryptoError::InvalidPublicKey(format!(
                "invalid ML-KEM-768 encapsulation key (FIPS 203 §7.2 check failed): {err}"
            ))
        })?;
        Ok(Self(bytes))
    }

    /// Parses and validates an [`MlKem768PublicKey`] from a byte slice.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; ML_KEM_768_PUBLIC_KEY_LEN] = slice.try_into().map_err(|_| {
            CryptoError::InvalidPublicKey(format!(
                "expected {ML_KEM_768_PUBLIC_KEY_LEN}-byte ML-KEM-768 public key, got {} bytes",
                slice.len()
            ))
        })?;
        Self::try_from_bytes(arr)
    }

    /// Returns the raw 1,184-byte ML-KEM-768 public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ML_KEM_768_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Encapsulates a fresh 32-byte ML-KEM-768 shared secret into a swap-pinned
    /// [`SecretBuffer`], returning `(ciphertext, shared_secret)`.
    fn encapsulate(
        &self,
        policy: MemoryLockPolicy,
    ) -> Result<(MlKem768Ciphertext, SecretBuffer), CryptoError> {
        let ek = ml_kem_768::EncapsKey::try_from_bytes(self.0).map_err(|err| {
            CryptoError::InvalidPublicKey(format!(
                "invalid ML-KEM-768 encapsulation key (FIPS 203 §7.2 check failed): {err}"
            ))
        })?;
        let res = (|| {
            let (ssk, ct) = ek.try_encaps_with_rng(&mut OsRng).map_err(|err| {
                CryptoError::KeyDerivationFailed(format!("ML-KEM-768 encapsulation failed: {err}"))
            })?;
            let ssk_bytes = Zeroizing::new(ssk.into_bytes());
            let shared_secret = SecretBuffer::with_policy(ssk_bytes.as_slice(), policy)?;
            Ok((
                MlKem768Ciphertext::from_bytes(ct.into_bytes()),
                shared_secret,
            ))
        })();
        scrub_stack_frame();
        res
    }
}

impl fmt::Debug for MlKem768PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = Sha256::digest(self.0);
        write!(
            f,
            "MlKem768PublicKey(len={}, sha256={}..)",
            self.0.len(),
            hex::encode(&digest[..8])
        )
    }
}

impl Serialize for MlKem768PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for MlKem768PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MlKem768PublicKeyVisitor;

        impl<'de> serde::de::Visitor<'de> for MlKem768PublicKeyVisitor {
            type Value = MlKem768PublicKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a valid {ML_KEM_768_PUBLIC_KEY_LEN}-byte ML-KEM-768 encapsulation key"
                )
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                MlKem768PublicKey::try_from_slice(v).map_err(serde::de::Error::custom)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut bytes = [0u8; ML_KEM_768_PUBLIC_KEY_LEN];
                for (idx, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq.next_element()?.ok_or_else(|| {
                        serde::de::Error::invalid_length(idx, &"1184 bytes for ML-KEM-768 key")
                    })?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "ML-KEM-768 public key exceeds {ML_KEM_768_PUBLIC_KEY_LEN} bytes"
                    )));
                }
                MlKem768PublicKey::try_from_bytes(bytes).map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_bytes(MlKem768PublicKeyVisitor)
    }
}

/// ML-KEM-768 KEM ciphertext (NIST FIPS 203, exact 1,088 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlKem768Ciphertext([u8; ML_KEM_768_CIPHERTEXT_LEN]);

impl MlKem768Ciphertext {
    /// Wraps a 1,088-byte ML-KEM-768 ciphertext array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ML_KEM_768_CIPHERTEXT_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses an [`MlKem768Ciphertext`] from a byte slice, rejecting non-1,088-byte inputs.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; ML_KEM_768_CIPHERTEXT_LEN] = slice.try_into().map_err(|_| {
            CryptoError::EnvelopeValidationFailed(format!(
                "expected {ML_KEM_768_CIPHERTEXT_LEN}-byte ML-KEM-768 ciphertext, got {} bytes",
                slice.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// Returns the raw 1,088-byte ML-KEM-768 ciphertext bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ML_KEM_768_CIPHERTEXT_LEN] {
        &self.0
    }
}

impl fmt::Debug for MlKem768Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = Sha256::digest(self.0);
        write!(
            f,
            "MlKem768Ciphertext(len={}, sha256={}..)",
            self.0.len(),
            hex::encode(&digest[..8])
        )
    }
}

impl Serialize for MlKem768Ciphertext {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for MlKem768Ciphertext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MlKem768CiphertextVisitor;

        impl<'de> serde::de::Visitor<'de> for MlKem768CiphertextVisitor {
            type Value = MlKem768Ciphertext;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a {ML_KEM_768_CIPHERTEXT_LEN}-byte ML-KEM-768 ciphertext"
                )
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                MlKem768Ciphertext::try_from_slice(v).map_err(serde::de::Error::custom)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut bytes = [0u8; ML_KEM_768_CIPHERTEXT_LEN];
                for (idx, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq.next_element()?.ok_or_else(|| {
                        serde::de::Error::invalid_length(
                            idx,
                            &"1088 bytes for ML-KEM-768 ciphertext",
                        )
                    })?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "ML-KEM-768 ciphertext exceeds {ML_KEM_768_CIPHERTEXT_LEN} bytes"
                    )));
                }
                Ok(MlKem768Ciphertext::from_bytes(bytes))
            }
        }

        deserializer.deserialize_bytes(MlKem768CiphertextVisitor)
    }
}

/// Client ML-KEM-768 private key seed (`d || z`, exact 64 bytes per NIST FIPS 203 §7.1)
/// stored inside a swap-pinned [`SecretBuffer`].
///
/// Expands the 2,400-byte ML-KEM-768 decapsulation key strictly on demand on the stack
/// during decapsulation and zeroizes all intermediates immediately. Intentionally omits
/// `Serialize` and `Clone` so seed material cannot be accidentally serialized or copied
/// onto unpinned heap memory.
pub struct MlKem768SecretSeed {
    seed: SecretBuffer,
}

impl MlKem768SecretSeed {
    /// Generates a fresh 64-byte `(d || z)` ML-KEM-768 seed via the OS CSPRNG inside pinned memory.
    pub fn generate(policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let mut seed = SecretBuffer::zeroed(ML_KEM_768_SEED_LEN, policy)?;
        OsRng.fill_bytes(seed.as_mut_slice());
        Ok(Self { seed })
    }

    /// Constructs an [`MlKem768SecretSeed`] from an existing 64-byte [`SecretBuffer`].
    pub fn from_secret_buffer(seed: SecretBuffer) -> Result<Self, CryptoError> {
        let _ = seed.try_as_array::<ML_KEM_768_SEED_LEN>()?;
        Ok(Self { seed })
    }

    /// Clones this seed into a separate page-isolated [`MlKem768SecretSeed`].
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        Ok(Self {
            seed: self.seed.try_clone()?,
        })
    }

    /// Expands the 64-byte `(d || z)` seed on demand and returns the corresponding
    /// [`MlKem768PublicKey`], immediately zeroizing the expanded decapsulation key and
    /// scrubbing the transient stack frame.
    pub fn public_key(&self) -> Result<MlKem768PublicKey, CryptoError> {
        let seed_arr = self.seed.try_as_array::<ML_KEM_768_SEED_LEN>()?;
        Ok(derive_mlkem768_public_key_from_seed(seed_arr))
    }

    /// Returns `true` if the backing seed page is pinned in physical RAM.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.seed.is_locked()
    }

    /// Returns the [`MemoryLockPolicy`] governing this seed.
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.seed.policy()
    }

    /// Returns `true` if the seed has been purged.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.seed.is_purged()
    }

    /// Immediately overwrites and unlocks the seed backing pages.
    pub fn purge(&mut self) {
        self.seed.purge();
    }
}

impl Zeroize for MlKem768SecretSeed {
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for MlKem768SecretSeed {}

impl Purgeable for MlKem768SecretSeed {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl ConstantTimeEq for MlKem768SecretSeed {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.seed.ct_eq(&other.seed)
    }
}

impl PartialEq for MlKem768SecretSeed {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for MlKem768SecretSeed {}

impl fmt::Debug for MlKem768SecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlKem768SecretSeed([REDACTED; locked={}, purged={}])",
            self.is_locked(),
            self.is_purged()
        )
    }
}

/// Hybrid device public key combining an RFC 7748 X25519 public key (32 bytes) and
/// a NIST FIPS 203 ML-KEM-768 encapsulation key (1,184 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HybridPublicKey {
    /// Classical X25519 public key (32 bytes).
    pub x25519: X25519PublicKey,
    /// Post-quantum ML-KEM-768 public encapsulation key (1,184 bytes, FIPS 203 §7.2 validated).
    pub ml_kem_768: MlKem768PublicKey,
}

/// Derives an [`MlKem768PublicKey`] directly from a 64-byte `(d || z)` seed slice
/// (such as `[32..96]` of Keystore v3's 128-byte [`SecretBuffer`]), immediately
/// zeroizing the expanded decapsulation key and scrubbing the transient stack frame.
#[inline(never)]
#[must_use]
pub fn derive_mlkem768_public_key_from_seed(seed: &[u8; ML_KEM_768_SEED_LEN]) -> MlKem768PublicKey {
    let ek_bytes = {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);

        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        drop(dk);
        ek.into_bytes()
    };
    scrub_stack_frame();
    MlKem768PublicKey(ek_bytes)
}

/// Decapsulates an ML-KEM-768 ciphertext directly from a 64-byte `(d || z)` seed slice,
/// returning `(shared_secret, SHA-256(ek))` while zeroizing the expanded decapsulation
/// key and scrubbing the active stack frame immediately before returning.
#[inline(never)]
fn mlkem768_decapsulate_from_seed_with_pk_hash(
    seed: &[u8; ML_KEM_768_SEED_LEN],
    ciphertext: &MlKem768Ciphertext,
    policy: MemoryLockPolicy,
) -> Result<(SecretBuffer, [u8; 32]), CryptoError> {
    let ct = ml_kem_768::CipherText::try_from_bytes(*ciphertext.as_bytes()).map_err(|err| {
        CryptoError::EnvelopeValidationFailed(format!("invalid ML-KEM-768 ciphertext: {err}"))
    })?;

    let res = (|| {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);

        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        let pk_sha256: [u8; 32] = Sha256::digest(ek.into_bytes()).into();

        let ssk = dk.try_decaps(&ct).map_err(|err| {
            CryptoError::KeyDerivationFailed(format!("ML-KEM-768 decapsulation failed: {err}"))
        })?;
        drop(dk);

        let ssk_bytes = Zeroizing::new(ssk.into_bytes());
        let ss = SecretBuffer::with_policy(ssk_bytes.as_slice(), policy)?;
        Ok((ss, pk_sha256))
    })();
    scrub_stack_frame();
    res
}

/// Borrows the `[0..32]` X25519 scalar and `[32..96]` ML-KEM-768 `(d || z)` seed directly
/// from Keystore v3's single 128-byte [`SecretBuffer`] without allocating or copying pages.
fn split_packed_v3_kem_slices(
    packed_secret: &SecretBuffer,
) -> Result<(&[u8; X25519_SECRET_KEY_LEN], &[u8; ML_KEM_768_SEED_LEN]), CryptoError> {
    let slice = packed_secret.try_as_slice()?;
    if slice.len() != PACKED_V3_KEYSTORE_PLAINTEXT_LEN {
        return Err(CryptoError::InvalidKeyLength {
            expected: PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
            actual: slice.len(),
        });
    }
    let x25519_scalar: &[u8; X25519_SECRET_KEY_LEN] = slice[..X25519_SECRET_KEY_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength {
            expected: X25519_SECRET_KEY_LEN,
            actual: slice.len(),
        })?;
    let mlkem_end = X25519_SECRET_KEY_LEN + ML_KEM_768_SEED_LEN;
    let mlkem_seed: &[u8; ML_KEM_768_SEED_LEN] = slice[X25519_SECRET_KEY_LEN..mlkem_end]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength {
            expected: ML_KEM_768_SEED_LEN,
            actual: slice.len().saturating_sub(X25519_SECRET_KEY_LEN),
        })?;
    Ok((x25519_scalar, mlkem_seed))
}

/// Derives `(X25519PublicKey, MlKem768PublicKey)` directly from Keystore v3's single
/// 128-byte packed [`SecretBuffer`] (`[0..32]` X25519 || `[32..96]` ML-KEM-768 || `[96..128]`
/// Ed25519) without splitting or allocating extra pinned keypair pages.
pub fn derive_hybrid_public_key_from_packed_v3(
    packed_secret: &SecretBuffer,
) -> Result<HybridPublicKey, CryptoError> {
    let (x25519_scalar, mlkem_seed) = split_packed_v3_kem_slices(packed_secret)?;
    let x25519 = derive_x25519_public_key_from_scalar(x25519_scalar);
    let ml_kem_768 = derive_mlkem768_public_key_from_seed(mlkem_seed);
    Ok(HybridPublicKey { x25519, ml_kem_768 })
}

/// Hybrid post-quantum device keypair keeping both the 32-byte X25519 secret scalar and
/// the 64-byte FIPS 203 ML-KEM-768 `(d || z)` seed in swap-pinned [`SecretBuffer`] memory.
///
/// Intentionally omits `Serialize` and `Clone`. Can unwrap both hybrid `X25519 + ML-KEM-768`
/// envelopes and pre-migration classical `X25519` envelopes via [`Self::x25519_secret_key`].
pub struct HybridClientKeyPair {
    x25519: X25519SecretKey,
    ml_kem_768: MlKem768SecretSeed,
    public_key: HybridPublicKey,
}

impl HybridClientKeyPair {
    /// Generates a fresh random [`HybridClientKeyPair`] using the OS CSPRNG.
    pub fn generate(policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let x25519 = X25519SecretKey::generate(policy)?;
        let ml_kem_768 = MlKem768SecretSeed::generate(policy)?;
        Self::from_secret_keys(x25519, ml_kem_768)
    }

    /// Deterministically derives a hybrid device [`HybridClientKeyPair`] from a client
    /// `master_key` and `device_context` via domain-separated HKDF-SHA256.
    pub fn derive_from_master_key(
        master_key: &SecretBuffer,
        device_context: &[u8],
        policy: MemoryLockPolicy,
    ) -> Result<Self, CryptoError> {
        let mut x25519_info =
            Vec::with_capacity(HYBRID_CLIENT_X25519_HKDF_LABEL.len() + 8 + device_context.len());
        x25519_info.extend_from_slice(HYBRID_CLIENT_X25519_HKDF_LABEL);
        append_len_prefixed(&mut x25519_info, device_context);

        let x25519_buf = derive_subkey(
            master_key,
            Some(HYBRID_CLIENT_X25519_HKDF_SALT),
            &x25519_info,
            X25519_SECRET_KEY_LEN,
            policy,
        )?;
        let x25519 = X25519SecretKey::from_secret_buffer(x25519_buf)?;

        let mut mlkem_info =
            Vec::with_capacity(HYBRID_CLIENT_MLKEM_HKDF_LABEL.len() + 8 + device_context.len());
        mlkem_info.extend_from_slice(HYBRID_CLIENT_MLKEM_HKDF_LABEL);
        append_len_prefixed(&mut mlkem_info, device_context);

        let mlkem_buf = derive_subkey(
            master_key,
            Some(HYBRID_CLIENT_MLKEM_HKDF_SALT),
            &mlkem_info,
            ML_KEM_768_SEED_LEN,
            policy,
        )?;
        let ml_kem_768 = MlKem768SecretSeed::from_secret_buffer(mlkem_buf)?;

        Self::from_secret_keys(x25519, ml_kem_768)
    }

    /// Reconstructs a [`HybridClientKeyPair`] from swap-pinned X25519 and ML-KEM-768 secrets.
    pub fn from_secret_keys(
        x25519: X25519SecretKey,
        ml_kem_768: MlKem768SecretSeed,
    ) -> Result<Self, CryptoError> {
        let public_key = HybridPublicKey {
            x25519: x25519.public_key()?,
            ml_kem_768: ml_kem_768.public_key()?,
        };
        Ok(Self {
            x25519,
            ml_kem_768,
            public_key,
        })
    }

    /// Returns the hybrid public key safe for Orchestration Server registration.
    #[must_use]
    pub const fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    /// Borrows the swap-pinned X25519 private scalar (also used to unwrap legacy classical envelopes).
    #[must_use]
    pub const fn x25519_secret_key(&self) -> &X25519SecretKey {
        &self.x25519
    }

    /// Borrows the swap-pinned 64-byte FIPS 203 ML-KEM-768 `(d || z)` seed.
    #[must_use]
    pub const fn ml_kem_768_seed(&self) -> &MlKem768SecretSeed {
        &self.ml_kem_768
    }

    /// Returns `true` if both underlying secret buffers are pinned in physical RAM.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.x25519.is_locked() && self.ml_kem_768.is_locked()
    }

    /// Returns the strictest [`MemoryLockPolicy`] across both secret components.
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.x25519.policy().strictest(self.ml_kem_768.policy())
    }

    /// Returns `true` if both secret components have been purged.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.x25519.is_purged() && self.ml_kem_768.is_purged()
    }

    /// Immediately overwrites and unlocks both secrets and zeroes cached public key bytes.
    pub fn purge(&mut self) {
        self.x25519.purge();
        self.ml_kem_768.purge();
        self.public_key.x25519.0.zeroize();
        self.public_key.ml_kem_768.0.zeroize();
    }
}

impl Zeroize for HybridClientKeyPair {
    fn zeroize(&mut self) {
        self.x25519.zeroize();
        self.ml_kem_768.zeroize();
        self.public_key.x25519.0.zeroize();
        self.public_key.ml_kem_768.0.zeroize();
    }
}

impl Drop for HybridClientKeyPair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for HybridClientKeyPair {}

impl Purgeable for HybridClientKeyPair {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl fmt::Debug for HybridClientKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridClientKeyPair")
            .field("public_key", &self.public_key)
            .field("x25519", &self.x25519)
            .field("ml_kem_768", &self.ml_kem_768)
            .finish()
    }
}

/// Supported asymmetric key-wrapping algorithms for recipient device envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum KeyWrapAlgorithm {
    /// X25519 ephemeral-static ECDH with HKDF-SHA256 and AES-256-GCM key wrapping.
    #[default]
    X25519HkdfSha256Aes256Gcm = 1,
    /// X25519 ephemeral-static ECDH with HKDF-SHA256 and ChaCha20-Poly1305 key wrapping.
    X25519HkdfSha256ChaCha20Poly1305 = 2,
    /// Post-quantum hybrid X25519 + ML-KEM-768 (FIPS 203) with HKDF-SHA256 and AES-256-GCM.
    X25519MlKem768HkdfSha256Aes256Gcm = 3,
    /// Post-quantum hybrid X25519 + ML-KEM-768 (FIPS 203) with HKDF-SHA256 and ChaCha20-Poly1305.
    X25519MlKem768HkdfSha256ChaCha20Poly1305 = 4,
}

impl KeyWrapAlgorithm {
    /// Returns the compact wire identifier for this key-wrapping algorithm.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Resolves a [`KeyWrapAlgorithm`] from its compact wire identifier.
    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::X25519HkdfSha256Aes256Gcm),
            2 => Some(Self::X25519HkdfSha256ChaCha20Poly1305),
            3 => Some(Self::X25519MlKem768HkdfSha256Aes256Gcm),
            4 => Some(Self::X25519MlKem768HkdfSha256ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Returns the canonical algorithm identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519HkdfSha256Aes256Gcm => "x25519-hkdf-sha256-aes-256-gcm",
            Self::X25519HkdfSha256ChaCha20Poly1305 => "x25519-hkdf-sha256-chacha20-poly1305",
            Self::X25519MlKem768HkdfSha256Aes256Gcm => "x25519-mlkem768-hkdf-sha256-aes-256-gcm",
            Self::X25519MlKem768HkdfSha256ChaCha20Poly1305 => {
                "x25519-mlkem768-hkdf-sha256-chacha20-poly1305"
            }
        }
    }

    /// Returns `true` if this algorithm uses Post-Quantum Hybrid `X25519 + ML-KEM-768`.
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(
            self,
            Self::X25519MlKem768HkdfSha256Aes256Gcm
                | Self::X25519MlKem768HkdfSha256ChaCha20Poly1305
        )
    }

    /// Returns the Post-Quantum Hybrid [`KeyWrapAlgorithm`] paired with `suite`.
    #[must_use]
    pub const fn hybrid_for_cipher_suite(suite: CipherSuite) -> Self {
        match suite {
            CipherSuite::Aes256Gcm => Self::X25519MlKem768HkdfSha256Aes256Gcm,
            CipherSuite::ChaCha20Poly1305 => Self::X25519MlKem768HkdfSha256ChaCha20Poly1305,
        }
    }

    /// Returns the classical X25519 [`KeyWrapAlgorithm`] paired with `suite`.
    #[must_use]
    pub const fn classical_for_cipher_suite(suite: CipherSuite) -> Self {
        match suite {
            CipherSuite::Aes256Gcm => Self::X25519HkdfSha256Aes256Gcm,
            CipherSuite::ChaCha20Poly1305 => Self::X25519HkdfSha256ChaCha20Poly1305,
        }
    }
}

impl fmt::Display for KeyWrapAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Domain scope bound into the authenticated key envelope header so workspace-level,
/// file-level, and identity-root envelopes cannot be substituted for one another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum EnvelopeScope {
    /// Wraps a shared workspace key-encryption key (WKEK).
    Workspace = 1,
    /// Wraps a per-document / per-file data-encryption key (DEK).
    #[default]
    File = 2,
    /// Wraps an account root signing key (`RSK_u`) for explicit Primary Admin Device transfer
    /// (ADR-005 §2.2, §3.1.5).
    IdentityRoot = 3,
}

impl EnvelopeScope {
    /// Returns the compact wire identifier for this envelope scope.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Resolves an [`EnvelopeScope`] from its wire identifier.
    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Workspace),
            2 => Some(Self::File),
            3 => Some(Self::IdentityRoot),
            _ => None,
        }
    }

    /// Returns the canonical scope label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::File => "file",
            Self::IdentityRoot => "identity_root",
        }
    }
}

impl fmt::Display for EnvelopeScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Options controlling [`wrap_key_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct WrapOptions<'a> {
    /// Asymmetric key-wrapping suite.
    pub algorithm: KeyWrapAlgorithm,
    /// Target key hierarchy scope (`Workspace`, `File`, or `IdentityRoot`).
    pub scope: EnvelopeScope,
    /// Monotonic key version (`>= 1`) bound into AEAD AAD to prevent version rollback.
    pub key_version: u32,
    /// Caller-supplied Associated Data (e.g. workspace ID, resource ID, recipient device ID).
    pub aad: &'a [u8],
    /// Optional explicit lock policy for ephemeral/intermediate secret buffers.
    /// Combined via [`MemoryLockPolicy::strictest`] with `key_to_wrap.policy()` so a
    /// `Required` key's intermediates are never downgraded.
    pub lock_policy: Option<MemoryLockPolicy>,
}

impl<'a> WrapOptions<'a> {
    /// Creates default classical file-scoped wrapping options with `key_version = 1` and `aad`,
    /// inheriting the wrapped key's [`MemoryLockPolicy`].
    #[must_use]
    pub const fn new(aad: &'a [u8]) -> Self {
        Self {
            algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::File,
            key_version: 1,
            aad,
            lock_policy: None,
        }
    }

    /// Creates default Post-Quantum Hybrid (`X25519 + ML-KEM-768`) file-scoped wrapping options
    /// with `key_version = 1` and `aad`, inheriting the wrapped key's [`MemoryLockPolicy`].
    #[must_use]
    pub const fn new_hybrid(aad: &'a [u8]) -> Self {
        Self {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::File,
            key_version: 1,
            aad,
            lock_policy: None,
        }
    }

    /// Sets an explicit minimum [`MemoryLockPolicy`] for ephemeral/intermediate wrap buffers.
    #[must_use]
    pub const fn with_lock_policy(mut self, policy: MemoryLockPolicy) -> Self {
        self.lock_policy = Some(policy);
        self
    }
}

/// Opaque wrapped symmetric key envelope safe for storage on the Orchestration Server.
///
/// Contains strictly public ephemeral key material, optional ML-KEM-768 KEM ciphertext
/// (exact 1,088 bytes iff `algorithm.is_hybrid()`), algorithm/version identifiers,
/// nonce, and AEAD-authenticated wrapped key ciphertext — never raw symmetric keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKeyEnvelope {
    /// Wire schema version (`KEY_ENVELOPE_VERSION`).
    pub envelope_version: u16,
    /// Key-wrapping algorithm used to seal the symmetric key.
    pub algorithm: KeyWrapAlgorithm,
    /// Key hierarchy scope (`Workspace`, `File`, or `IdentityRoot`), cryptographically bound via AAD.
    pub scope: EnvelopeScope,
    /// Monotonic key version (`>= 1`) for rollback detection and key rotation.
    pub key_version: u32,
    /// One-time 32-byte X25519 ephemeral public key paired with the recipient public key.
    pub ephemeral_public_key: Vec<u8>,
    /// Optional 1,088-byte FIPS 203 ML-KEM-768 ciphertext (present iff `algorithm.is_hybrid()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ciphertext: Option<Vec<u8>>,
    /// 12-byte AEAD nonce used to seal `wrapped_key_ciphertext`.
    pub nonce: Vec<u8>,
    /// Authenticated wrapped symmetric key ciphertext (`KEY_LEN + TAG_LEN` bytes).
    pub wrapped_key_ciphertext: Vec<u8>,
}

/// Seals a 256-bit symmetric key (`dek`) for `recipient_pubkey` with authenticated `aad`
/// using [`KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm`], [`EnvelopeScope::File`], and `key_version = 1`.
pub fn wrap_key(
    dek: &SecretBuffer,
    recipient_pubkey: &X25519PublicKey,
    aad: &[u8],
) -> Result<WrappedKeyEnvelope, CryptoError> {
    wrap_key_with_options(dek, recipient_pubkey, WrapOptions::new(aad))
}

/// Seals a 256-bit symmetric key (`key_to_wrap`) for `recipient_pubkey` using explicit
/// classical X25519 [`WrapOptions`] (algorithm, scope, key version, AAD, and memory-lock policy).
///
/// Fails closed if `options.algorithm.is_hybrid()` (use [`wrap_key_hybrid_with_options`] instead).
pub fn wrap_key_with_options(
    key_to_wrap: &SecretBuffer,
    recipient_pubkey: &X25519PublicKey,
    options: WrapOptions<'_>,
) -> Result<WrappedKeyEnvelope, CryptoError> {
    if options.algorithm.is_hybrid() {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "classical wrap_key_with_options cannot use hybrid algorithm `{}` (use wrap_key_hybrid_with_options)",
            options.algorithm
        )));
    }
    if options.key_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "key_version must be >= 1".to_owned(),
        ));
    }
    let dek_bytes = key_to_wrap.try_as_array::<KEY_LEN>()?;
    let effective_policy = options.lock_policy.map_or_else(
        || key_to_wrap.policy(),
        |p| key_to_wrap.policy().strictest(p),
    );

    // Ephemeral X25519 secret scalar and all KEM/AEAD intermediates honor `effective_policy`.
    let ephemeral_secret = X25519SecretKey::generate(effective_policy)?;
    let ephemeral_public = ephemeral_secret.public_key()?;
    let shared_secret = ephemeral_secret.diffie_hellman(recipient_pubkey, effective_policy)?;
    drop(ephemeral_secret);

    let wrapping_key = derive_kem_wrapping_key(
        &shared_secret,
        KEY_ENVELOPE_VERSION,
        options.algorithm,
        options.scope,
        &ephemeral_public,
        recipient_pubkey,
        effective_policy,
    )?;
    drop(shared_secret);

    let canonical_aad = build_envelope_aad(
        KEY_ENVELOPE_VERSION,
        options.algorithm,
        options.scope,
        options.key_version,
        &ephemeral_public,
        recipient_pubkey,
        options.aad,
    );

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    // Copy plaintext key into a temporary pinned buffer that is encrypted in-place,
    // ensuring plaintext bytes never sit in an unpinned Vec<u8> or downgrade lock policy.
    let mut seal_buf = SecretBuffer::with_policy(dek_bytes, effective_policy)?;
    let tag = aead_encrypt_in_place(
        options.algorithm,
        &wrapping_key,
        &nonce,
        &canonical_aad,
        seal_buf.as_mut_slice(),
    )?;

    let mut wrapped_key_ciphertext = Vec::with_capacity(KEY_LEN + TAG_LEN);
    wrapped_key_ciphertext.extend_from_slice(seal_buf.as_slice());
    wrapped_key_ciphertext.extend_from_slice(&tag);

    Ok(WrappedKeyEnvelope {
        envelope_version: KEY_ENVELOPE_VERSION,
        algorithm: options.algorithm,
        scope: options.scope,
        key_version: options.key_version,
        ephemeral_public_key: ephemeral_public.as_bytes().to_vec(),
        kem_ciphertext: None,
        nonce: nonce.to_vec(),
        wrapped_key_ciphertext,
    })
}

/// Unwraps a classical X25519 `envelope` using `client_privkey` and verifies `aad`, returning the
/// recovered 256-bit key in a swap-pinned [`SecretBuffer`] inheriting `client_privkey.policy()`.
pub fn unwrap_key(
    envelope: &WrappedKeyEnvelope,
    client_privkey: &X25519SecretKey,
    aad: &[u8],
) -> Result<SecretBuffer, CryptoError> {
    unwrap_key_with_policy(envelope, client_privkey, aad, client_privkey.policy())
}

/// Unwraps a classical X25519 `envelope` using `client_privkey` and verifies `aad`, writing the
/// recovered symmetric key directly into a [`SecretBuffer`] governed by `policy`.
///
/// Fails closed if `envelope.algorithm.is_hybrid()` or `envelope.kem_ciphertext.is_some()`.
pub fn unwrap_key_with_policy(
    envelope: &WrappedKeyEnvelope,
    client_privkey: &X25519SecretKey,
    aad: &[u8],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let scalar = client_privkey
        .scalar
        .try_as_array::<X25519_SECRET_KEY_LEN>()?;
    unwrap_key_from_x25519_scalar_with_policy(
        envelope,
        scalar,
        client_privkey.policy(),
        aad,
        policy,
    )
}

/// Unwraps a classical X25519 `envelope` directly using `[0..32]` of Keystore v3's
/// single 128-byte packed [`SecretBuffer`] (`[0..32]` X25519 || `[32..96]` ML-KEM-768 ||
/// `[96..128]` Ed25519) without splitting or allocating extra pinned keypair pages.
pub fn unwrap_key_from_packed_v3_with_policy(
    envelope: &WrappedKeyEnvelope,
    packed_secret: &SecretBuffer,
    aad: &[u8],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let (x25519_scalar, _mlkem_seed) = split_packed_v3_kem_slices(packed_secret)?;
    unwrap_key_from_x25519_scalar_with_policy(
        envelope,
        x25519_scalar,
        packed_secret.policy(),
        aad,
        policy,
    )
}

fn unwrap_key_from_x25519_scalar_with_policy(
    envelope: &WrappedKeyEnvelope,
    x25519_scalar: &[u8; X25519_SECRET_KEY_LEN],
    key_policy: MemoryLockPolicy,
    aad: &[u8],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    if envelope.algorithm.is_hybrid() || envelope.kem_ciphertext.is_some() {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "classical unwrap_key_with_policy cannot unwrap hybrid envelope `{}` (use unwrap_key_hybrid_with_policy)",
            envelope.algorithm
        )));
    }
    if envelope.envelope_version != KEY_ENVELOPE_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported key envelope version {} (expected {KEY_ENVELOPE_VERSION})",
            envelope.envelope_version
        )));
    }
    if envelope.key_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "key_version must be >= 1".to_owned(),
        ));
    }
    if envelope.nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonceLength {
            expected: NONCE_LEN,
            actual: envelope.nonce.len(),
        });
    }
    if envelope.wrapped_key_ciphertext.len() != KEY_LEN + TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }

    let intermediate_policy = policy.strictest(key_policy);
    let ephemeral_public = X25519PublicKey::try_from_slice(&envelope.ephemeral_public_key)?;
    let recipient_public = derive_x25519_public_key_from_scalar(x25519_scalar);
    let shared_secret =
        x25519_diffie_hellman_from_scalar(x25519_scalar, &ephemeral_public, intermediate_policy)?;

    let wrapping_key = derive_kem_wrapping_key(
        &shared_secret,
        envelope.envelope_version,
        envelope.algorithm,
        envelope.scope,
        &ephemeral_public,
        &recipient_public,
        intermediate_policy,
    )?;
    drop(shared_secret);

    let canonical_aad = build_envelope_aad(
        envelope.envelope_version,
        envelope.algorithm,
        envelope.scope,
        envelope.key_version,
        &ephemeral_public,
        &recipient_public,
        aad,
    );

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&envelope.nonce);

    let (ct_body, tag_slice) = envelope.wrapped_key_ciphertext.split_at(KEY_LEN);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(tag_slice);

    // Decrypt directly inside the target page-pinned SecretBuffer so raw DEK/WKEK
    // bytes never materialize outside pinned memory; on tag failure `unwrapped` drops and purges.
    let mut unwrapped = SecretBuffer::with_policy(ct_body, policy)?;
    aead_decrypt_in_place(
        envelope.algorithm,
        &wrapping_key,
        &nonce,
        &canonical_aad,
        unwrapped.as_mut_slice(),
        &tag,
    )?;

    Ok(unwrapped)
}

/// Seals a 256-bit symmetric key (`dek`) for a hybrid `X25519 + ML-KEM-768` recipient using
/// [`KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm`], [`EnvelopeScope::File`], and
/// `key_version = 1`.
pub fn wrap_key_hybrid(
    dek: &SecretBuffer,
    recipient_pubkey: &HybridPublicKey,
    aad: &[u8],
) -> Result<WrappedKeyEnvelope, CryptoError> {
    wrap_key_hybrid_with_options(dek, recipient_pubkey, WrapOptions::new_hybrid(aad))
}

/// Seals a 256-bit symmetric key (`key_to_wrap`) for a hybrid `X25519 + ML-KEM-768`
/// `recipient_pubkey` using the IND-CCA2 hybrid KEM combiner:
///
/// 1. Ephemeral-static X25519 ECDH (`ss_x25519`, contributory check) + ML-KEM-768 encapsulation
///    (`(ct_mlkem, ss_mlkem)`).
/// 2. Swap-pinned combined IKM: `ikm = ss_mlkem (32B) || ss_x25519 (32B)`.
/// 3. HKDF-SHA256 (`salt = "veil-v1-hybrid-x25519-mlkem768-kem-salt"`,
///    `info = "veil-v1-hybrid-x25519-mlkem768-kem-wrap" || envelope_version (u16 BE) ||
///    [algorithm.id()] || [scope.id()] || SHA256(ct_mlkem) || SHA256(pk_mlkem) ||
///    eph_x25519_pk || rec_x25519_pk`) -> 256-bit AEAD KEK.
/// 4. AEAD seal with fresh 96-bit CSPRNG nonce and canonical length-prefixed AAD binding
///    `algorithm`, `scope`, `key_version`, `eph_x25519_pk`, `rec_x25519_pk`, `SHA256(ct_mlkem)`,
///    `SHA256(pk_mlkem)`, and caller context `aad`.
/// 5. Immediate zeroization of all intermediate shared secrets, IKM, and wrapping KEK.
pub fn wrap_key_hybrid_with_options(
    key_to_wrap: &SecretBuffer,
    recipient_pubkey: &HybridPublicKey,
    options: WrapOptions<'_>,
) -> Result<WrappedKeyEnvelope, CryptoError> {
    if !options.algorithm.is_hybrid() {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "wrap_key_hybrid_with_options requires a hybrid KeyWrapAlgorithm, got `{}`",
            options.algorithm
        )));
    }
    if options.key_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "key_version must be >= 1".to_owned(),
        ));
    }

    let dek_bytes = key_to_wrap.try_as_array::<KEY_LEN>()?;
    let effective_policy = options.lock_policy.map_or_else(
        || key_to_wrap.policy(),
        |p| key_to_wrap.policy().strictest(p),
    );

    // Combine ss_mlkem (32B) || ss_x25519 (32B) strictly inside a swap-pinned SecretBuffer,
    // dropping each component shared secret immediately to keep pinned-page pressure minimal.
    let mut ikm = SecretBuffer::zeroed(
        ML_KEM_768_SHARED_SECRET_LEN + X25519_SECRET_KEY_LEN,
        effective_policy,
    )?;

    let ephemeral_public = {
        let ephemeral_secret = X25519SecretKey::generate(effective_policy)?;
        let eph_pk = ephemeral_secret.public_key()?;
        let ss_x25519 =
            ephemeral_secret.diffie_hellman(&recipient_pubkey.x25519, effective_policy)?;
        drop(ephemeral_secret);
        ikm.as_mut_slice()[ML_KEM_768_SHARED_SECRET_LEN..]
            .copy_from_slice(ss_x25519.try_as_slice()?);
        drop(ss_x25519);
        eph_pk
    };

    let mlkem_ciphertext = {
        let (ct_mlkem, ss_mlkem) = recipient_pubkey.ml_kem_768.encapsulate(effective_policy)?;
        ikm.as_mut_slice()[..ML_KEM_768_SHARED_SECRET_LEN]
            .copy_from_slice(ss_mlkem.try_as_slice()?);
        drop(ss_mlkem);
        ct_mlkem
    };

    let ct_mlkem_sha256: [u8; 32] = Sha256::digest(mlkem_ciphertext.as_bytes()).into();
    let pk_mlkem_sha256: [u8; 32] = Sha256::digest(recipient_pubkey.ml_kem_768.as_bytes()).into();

    let wrapping_key = derive_hybrid_kem_wrapping_key(
        &ikm,
        KEY_ENVELOPE_VERSION,
        options.algorithm,
        options.scope,
        &ct_mlkem_sha256,
        &pk_mlkem_sha256,
        &ephemeral_public,
        &recipient_pubkey.x25519,
        effective_policy,
    )?;
    drop(ikm);

    let canonical_aad = build_hybrid_envelope_aad(
        KEY_ENVELOPE_VERSION,
        options.algorithm,
        options.scope,
        options.key_version,
        &ephemeral_public,
        &recipient_pubkey.x25519,
        &ct_mlkem_sha256,
        &pk_mlkem_sha256,
        options.aad,
    );

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let mut seal_buf = SecretBuffer::with_policy(dek_bytes, effective_policy)?;
    let tag = aead_encrypt_in_place(
        options.algorithm,
        &wrapping_key,
        &nonce,
        &canonical_aad,
        seal_buf.as_mut_slice(),
    )?;
    drop(wrapping_key);

    let mut wrapped_key_ciphertext = Vec::with_capacity(KEY_LEN + TAG_LEN);
    wrapped_key_ciphertext.extend_from_slice(seal_buf.as_slice());
    wrapped_key_ciphertext.extend_from_slice(&tag);
    drop(seal_buf);

    Ok(WrappedKeyEnvelope {
        envelope_version: KEY_ENVELOPE_VERSION,
        algorithm: options.algorithm,
        scope: options.scope,
        key_version: options.key_version,
        ephemeral_public_key: ephemeral_public.as_bytes().to_vec(),
        kem_ciphertext: Some(mlkem_ciphertext.as_bytes().to_vec()),
        nonce: nonce.to_vec(),
        wrapped_key_ciphertext,
    })
}

/// Unwraps a hybrid `X25519 + ML-KEM-768` `envelope` using `client_keypair` and verifies `aad`,
/// returning the recovered 256-bit key in a swap-pinned [`SecretBuffer`] inheriting
/// `client_keypair.policy()`.
pub fn unwrap_key_hybrid(
    envelope: &WrappedKeyEnvelope,
    client_keypair: &HybridClientKeyPair,
    aad: &[u8],
) -> Result<SecretBuffer, CryptoError> {
    unwrap_key_hybrid_with_policy(envelope, client_keypair, aad, client_keypair.policy())
}

/// Unwraps a hybrid `X25519 + ML-KEM-768` `envelope` using `client_keypair` and verifies `aad`,
/// writing the recovered 256-bit key directly into a [`SecretBuffer`] governed by `policy`.
///
/// Expands the ML-KEM-768 decapsulation key strictly on demand, combines `ss_mlkem || ss_x25519`
/// in swap-pinned memory, and immediately wipes all intermediate secrets on both success and
/// authentication failure (including ML-KEM implicit rejection on tampered `kem_ciphertext`).
pub fn unwrap_key_hybrid_with_policy(
    envelope: &WrappedKeyEnvelope,
    client_keypair: &HybridClientKeyPair,
    aad: &[u8],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let x25519_scalar = client_keypair
        .x25519_secret_key()
        .scalar
        .try_as_array::<X25519_SECRET_KEY_LEN>()?;
    let mlkem_seed = client_keypair
        .ml_kem_768_seed()
        .seed
        .try_as_array::<ML_KEM_768_SEED_LEN>()?;
    unwrap_key_hybrid_from_slices_with_policy(
        envelope,
        x25519_scalar,
        mlkem_seed,
        client_keypair.policy(),
        aad,
        policy,
    )
}

/// Unwraps a hybrid `X25519 + ML-KEM-768` `envelope` directly using `[0..32]` (X25519) and
/// `[32..96]` (ML-KEM-768 `(d || z)` seed) of Keystore v3's single 128-byte packed
/// [`SecretBuffer`] without splitting or allocating extra pinned keypair pages.
pub fn unwrap_key_hybrid_from_packed_v3_with_policy(
    envelope: &WrappedKeyEnvelope,
    packed_secret: &SecretBuffer,
    aad: &[u8],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let (x25519_scalar, mlkem_seed) = split_packed_v3_kem_slices(packed_secret)?;
    unwrap_key_hybrid_from_slices_with_policy(
        envelope,
        x25519_scalar,
        mlkem_seed,
        packed_secret.policy(),
        aad,
        policy,
    )
}

fn unwrap_key_hybrid_from_slices_with_policy(
    envelope: &WrappedKeyEnvelope,
    x25519_scalar: &[u8; X25519_SECRET_KEY_LEN],
    mlkem_seed: &[u8; ML_KEM_768_SEED_LEN],
    key_policy: MemoryLockPolicy,
    aad: &[u8],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    if !envelope.algorithm.is_hybrid() {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "unwrap_key_hybrid_with_policy requires a hybrid KeyWrapAlgorithm, got `{}`",
            envelope.algorithm
        )));
    }
    if envelope.envelope_version != KEY_ENVELOPE_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported key envelope version {} (expected {KEY_ENVELOPE_VERSION})",
            envelope.envelope_version
        )));
    }
    if envelope.key_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "key_version must be >= 1".to_owned(),
        ));
    }
    if envelope.nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonceLength {
            expected: NONCE_LEN,
            actual: envelope.nonce.len(),
        });
    }
    if envelope.wrapped_key_ciphertext.len() != KEY_LEN + TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }

    let kem_ct_slice = envelope.kem_ciphertext.as_deref().ok_or_else(|| {
        CryptoError::EnvelopeValidationFailed(
            "hybrid key envelope is missing required ML-KEM-768 kem_ciphertext".to_owned(),
        )
    })?;
    let mlkem_ciphertext = MlKem768Ciphertext::try_from_slice(kem_ct_slice)?;

    let intermediate_policy = policy.strictest(key_policy);
    let ephemeral_public = X25519PublicKey::try_from_slice(&envelope.ephemeral_public_key)?;
    let recipient_x25519_public = derive_x25519_public_key_from_scalar(x25519_scalar);

    let mut ikm = SecretBuffer::zeroed(
        ML_KEM_768_SHARED_SECRET_LEN + X25519_SECRET_KEY_LEN,
        intermediate_policy,
    )?;

    {
        let ss_x25519 = x25519_diffie_hellman_from_scalar(
            x25519_scalar,
            &ephemeral_public,
            intermediate_policy,
        )?;
        ikm.as_mut_slice()[ML_KEM_768_SHARED_SECRET_LEN..]
            .copy_from_slice(ss_x25519.try_as_slice()?);
        drop(ss_x25519);
    }

    let pk_mlkem_sha256 = {
        let (ss_mlkem, pk_sha256) = mlkem768_decapsulate_from_seed_with_pk_hash(
            mlkem_seed,
            &mlkem_ciphertext,
            intermediate_policy,
        )?;
        ikm.as_mut_slice()[..ML_KEM_768_SHARED_SECRET_LEN]
            .copy_from_slice(ss_mlkem.try_as_slice()?);
        drop(ss_mlkem);
        pk_sha256
    };

    let ct_mlkem_sha256: [u8; 32] = Sha256::digest(mlkem_ciphertext.as_bytes()).into();

    let wrapping_key = derive_hybrid_kem_wrapping_key(
        &ikm,
        envelope.envelope_version,
        envelope.algorithm,
        envelope.scope,
        &ct_mlkem_sha256,
        &pk_mlkem_sha256,
        &ephemeral_public,
        &recipient_x25519_public,
        intermediate_policy,
    )?;
    drop(ikm);

    let canonical_aad = build_hybrid_envelope_aad(
        envelope.envelope_version,
        envelope.algorithm,
        envelope.scope,
        envelope.key_version,
        &ephemeral_public,
        &recipient_x25519_public,
        &ct_mlkem_sha256,
        &pk_mlkem_sha256,
        aad,
    );

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&envelope.nonce);

    let (ct_body, tag_slice) = envelope.wrapped_key_ciphertext.split_at(KEY_LEN);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(tag_slice);

    let mut unwrapped = SecretBuffer::with_policy(ct_body, policy)?;
    aead_decrypt_in_place(
        envelope.algorithm,
        &wrapping_key,
        &nonce,
        &canonical_aad,
        unwrapped.as_mut_slice(),
        &tag,
    )?;
    drop(wrapping_key);

    Ok(unwrapped)
}

/// Versioned workspace-level key envelope sealing a Workspace Key (WKEK) for an
/// authorized member's registered device public key.
///
/// Binds `format_version`, `workspace_id`, `recipient_device_id`, and
/// `workspace_key_version` into the AEAD Associated Data to prevent cross-workspace
/// or cross-device envelope substitution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceKeyEnvelope {
    /// Envelope structure version (`KEY_ENVELOPE_VERSION`).
    pub format_version: u16,
    /// Opaque workspace identifier to which this key belongs.
    pub workspace_id: String,
    /// Opaque target device identifier whose public key wraps the workspace key.
    pub recipient_device_id: String,
    /// Monotonic workspace key epoch (`>= 1`).
    pub workspace_key_version: u32,
    /// Underlying asymmetric key envelope (`scope == EnvelopeScope::Workspace`).
    pub wrapped_key: WrappedKeyEnvelope,
}

impl WorkspaceKeyEnvelope {
    /// Wraps a 256-bit `workspace_key` for `recipient_pubkey`, cryptographically binding
    /// workspace and device metadata into AAD.
    pub fn wrap(
        workspace_key: &SecretBuffer,
        workspace_id: impl Into<String>,
        recipient_device_id: impl Into<String>,
        workspace_key_version: u32,
        algorithm: KeyWrapAlgorithm,
        recipient_pubkey: &X25519PublicKey,
    ) -> Result<Self, CryptoError> {
        let workspace_id = workspace_id.into();
        let recipient_device_id = recipient_device_id.into();
        validate_non_empty_id("workspace_id", &workspace_id)?;
        validate_non_empty_id("recipient_device_id", &recipient_device_id)?;
        if workspace_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version must be >= 1".to_owned(),
            ));
        }

        let aad = build_workspace_context_aad(
            KEY_ENVELOPE_VERSION,
            &workspace_id,
            &recipient_device_id,
            workspace_key_version,
        );
        let wrapped_key = wrap_key_with_options(
            workspace_key,
            recipient_pubkey,
            WrapOptions {
                algorithm,
                scope: EnvelopeScope::Workspace,
                key_version: workspace_key_version,
                aad: &aad,
                lock_policy: Some(workspace_key.policy()),
            },
        )?;

        Ok(Self {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id,
            recipient_device_id,
            workspace_key_version,
            wrapped_key,
        })
    }

    /// Verifies caller-expected workspace and device context against the envelope metadata,
    /// validates version/scope invariants, and unwraps the workspace key into a pinned [`SecretBuffer`].
    pub fn unwrap(
        &self,
        client_privkey: &X25519SecretKey,
        expected_workspace_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported WorkspaceKeyEnvelope version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_non_empty_id("expected_device_id", expected_device_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;
        validate_expected_id(
            "recipient_device_id",
            expected_device_id,
            &self.recipient_device_id,
        )?;
        if self.wrapped_key.scope != EnvelopeScope::Workspace {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "expected workspace envelope scope, got {}",
                self.wrapped_key.scope
            )));
        }
        if self.wrapped_key.key_version != self.workspace_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version mismatch between outer descriptor and inner envelope"
                    .to_owned(),
            ));
        }

        let aad = build_workspace_context_aad(
            self.format_version,
            expected_workspace_id,
            expected_device_id,
            self.workspace_key_version,
        );
        unwrap_key_with_policy(&self.wrapped_key, client_privkey, &aad, policy)
    }

    /// Wraps a 256-bit `workspace_key` for a hybrid `X25519 + ML-KEM-768` `recipient_pubkey`,
    /// cryptographically binding workspace and device metadata into canonical hybrid AAD.
    pub fn wrap_hybrid(
        workspace_key: &SecretBuffer,
        workspace_id: impl Into<String>,
        recipient_device_id: impl Into<String>,
        workspace_key_version: u32,
        algorithm: KeyWrapAlgorithm,
        recipient_pubkey: &HybridPublicKey,
    ) -> Result<Self, CryptoError> {
        let workspace_id = workspace_id.into();
        let recipient_device_id = recipient_device_id.into();
        validate_non_empty_id("workspace_id", &workspace_id)?;
        validate_non_empty_id("recipient_device_id", &recipient_device_id)?;
        if workspace_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version must be >= 1".to_owned(),
            ));
        }

        let aad = build_workspace_context_aad(
            KEY_ENVELOPE_VERSION,
            &workspace_id,
            &recipient_device_id,
            workspace_key_version,
        );
        let wrapped_key = wrap_key_hybrid_with_options(
            workspace_key,
            recipient_pubkey,
            WrapOptions {
                algorithm,
                scope: EnvelopeScope::Workspace,
                key_version: workspace_key_version,
                aad: &aad,
                lock_policy: Some(workspace_key.policy()),
            },
        )?;

        Ok(Self {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id,
            recipient_device_id,
            workspace_key_version,
            wrapped_key,
        })
    }

    /// Verifies caller-expected workspace and device context against the hybrid envelope
    /// metadata and unwraps the workspace key into a swap-pinned [`SecretBuffer`].
    pub fn unwrap_hybrid(
        &self,
        client_keypair: &HybridClientKeyPair,
        expected_workspace_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported WorkspaceKeyEnvelope version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_non_empty_id("expected_device_id", expected_device_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;
        validate_expected_id(
            "recipient_device_id",
            expected_device_id,
            &self.recipient_device_id,
        )?;
        if self.wrapped_key.scope != EnvelopeScope::Workspace {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "expected workspace envelope scope, got {}",
                self.wrapped_key.scope
            )));
        }
        if self.wrapped_key.key_version != self.workspace_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version mismatch between outer descriptor and inner envelope"
                    .to_owned(),
            ));
        }

        let aad = build_workspace_context_aad(
            self.format_version,
            expected_workspace_id,
            expected_device_id,
            self.workspace_key_version,
        );
        unwrap_key_hybrid_with_policy(&self.wrapped_key, client_keypair, &aad, policy)
    }

    /// Fail-closed version-pinned hybrid unwrap verifying expected `workspace_id`,
    /// `device_id`, and `workspace_key_version` before performing KEM decapsulation and
    /// AEAD decryption.
    pub fn unwrap_hybrid_expected(
        &self,
        client_keypair: &HybridClientKeyPair,
        expected_workspace_id: &str,
        expected_device_id: &str,
        expected_workspace_key_version: u32,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if expected_workspace_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "expected workspace_key_version must be >= 1".to_owned(),
            ));
        }
        if self.workspace_key_version != expected_workspace_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "workspace_key_version mismatch: expected {expected_workspace_key_version}, envelope contained {}",
                self.workspace_key_version
            )));
        }
        self.unwrap_hybrid(
            client_keypair,
            expected_workspace_id,
            expected_device_id,
            policy,
        )
    }

    fn validate_context_and_build_aad(
        &self,
        expected_workspace_id: &str,
        expected_device_id: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported WorkspaceKeyEnvelope version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_non_empty_id("expected_device_id", expected_device_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;
        validate_expected_id(
            "recipient_device_id",
            expected_device_id,
            &self.recipient_device_id,
        )?;
        if self.wrapped_key.scope != EnvelopeScope::Workspace {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "expected workspace envelope scope, got {}",
                self.wrapped_key.scope
            )));
        }
        if self.wrapped_key.key_version != self.workspace_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version mismatch between outer descriptor and inner envelope"
                    .to_owned(),
            ));
        }

        Ok(build_workspace_context_aad(
            self.format_version,
            expected_workspace_id,
            expected_device_id,
            self.workspace_key_version,
        ))
    }

    /// Unwraps a classical X25519 workspace key envelope directly from Keystore v3's
    /// single 128-byte packed [`SecretBuffer`] without allocating extra keypair pages.
    pub fn unwrap_from_packed_v3(
        &self,
        packed_secret: &SecretBuffer,
        expected_workspace_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        let aad = self.validate_context_and_build_aad(expected_workspace_id, expected_device_id)?;
        unwrap_key_from_packed_v3_with_policy(&self.wrapped_key, packed_secret, &aad, policy)
    }

    /// Unwraps a hybrid `X25519 + ML-KEM-768` workspace key envelope directly from
    /// Keystore v3's single 128-byte packed [`SecretBuffer`] without allocating extra
    /// keypair pages.
    pub fn unwrap_hybrid_from_packed_v3(
        &self,
        packed_secret: &SecretBuffer,
        expected_workspace_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        let aad = self.validate_context_and_build_aad(expected_workspace_id, expected_device_id)?;
        unwrap_key_hybrid_from_packed_v3_with_policy(&self.wrapped_key, packed_secret, &aad, policy)
    }

    /// Fail-closed version-pinned hybrid unwrap directly from Keystore v3's single
    /// 128-byte packed [`SecretBuffer`].
    pub fn unwrap_hybrid_expected_from_packed_v3(
        &self,
        packed_secret: &SecretBuffer,
        expected_workspace_id: &str,
        expected_device_id: &str,
        expected_workspace_key_version: u32,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if expected_workspace_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "expected workspace_key_version must be >= 1".to_owned(),
            ));
        }
        if self.workspace_key_version != expected_workspace_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "workspace_key_version mismatch: expected {expected_workspace_key_version}, envelope contained {}",
                self.workspace_key_version
            )));
        }
        self.unwrap_hybrid_from_packed_v3(
            packed_secret,
            expected_workspace_id,
            expected_device_id,
            policy,
        )
    }
}

/// Serde adapter for [`CipherSuite`] (defined in `aead.rs`) using its wire ID.
mod cipher_suite_wire_serde {
    use super::{CipherSuite, Deserialize, Deserializer, Serializer};

    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub(super) fn serialize<S: Serializer>(
        suite: &CipherSuite,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(suite.id())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<CipherSuite, D::Error> {
        let id = u8::deserialize(deserializer)?;
        CipherSuite::from_id(id).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown CipherSuite wire identifier: {id}"))
        })
    }
}

/// Versioned file-level key envelope sealing a per-document Data Encryption Key (DEK)
/// directly for a recipient device's public key (classical X25519 or hybrid X25519 + ML-KEM-768).
///
/// Binds `format_version`, `workspace_id`, `resource_id`, `recipient_device_id`,
/// `payload_cipher_suite`, and `file_key_version` into AEAD Associated Data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileKeyEnvelope {
    /// Envelope structure version (`KEY_ENVELOPE_VERSION`).
    pub format_version: u16,
    /// Opaque workspace identifier governing the file.
    pub workspace_id: String,
    /// Opaque document/resource identifier protected by this DEK.
    pub resource_id: String,
    /// Opaque target device identifier whose public key wraps the DEK.
    pub recipient_device_id: String,
    /// Symmetric AEAD cipher suite used to encrypt the underlying file blob.
    #[serde(with = "cipher_suite_wire_serde")]
    pub payload_cipher_suite: CipherSuite,
    /// Monotonic per-file DEK version (`>= 1`) rotated upon re-keying or revocation.
    pub file_key_version: u32,
    /// Underlying asymmetric key envelope (`scope == EnvelopeScope::File`).
    pub wrapped_key: WrappedKeyEnvelope,
}

impl FileKeyEnvelope {
    /// Wraps a per-file 256-bit `dek` for `recipient_pubkey`, binding workspace, resource,
    /// recipient device, payload cipher suite, and key version into AAD.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap(
        dek: &SecretBuffer,
        workspace_id: impl Into<String>,
        resource_id: impl Into<String>,
        recipient_device_id: impl Into<String>,
        payload_cipher_suite: CipherSuite,
        file_key_version: u32,
        algorithm: KeyWrapAlgorithm,
        recipient_pubkey: &X25519PublicKey,
    ) -> Result<Self, CryptoError> {
        let workspace_id = workspace_id.into();
        let resource_id = resource_id.into();
        let recipient_device_id = recipient_device_id.into();
        validate_non_empty_id("workspace_id", &workspace_id)?;
        validate_non_empty_id("resource_id", &resource_id)?;
        validate_non_empty_id("recipient_device_id", &recipient_device_id)?;
        if file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "file_key_version must be >= 1".to_owned(),
            ));
        }

        let aad = build_file_context_aad(
            KEY_ENVELOPE_VERSION,
            &workspace_id,
            &resource_id,
            &recipient_device_id,
            payload_cipher_suite,
            file_key_version,
        );
        let wrapped_key = wrap_key_with_options(
            dek,
            recipient_pubkey,
            WrapOptions {
                algorithm,
                scope: EnvelopeScope::File,
                key_version: file_key_version,
                aad: &aad,
                lock_policy: Some(dek.policy()),
            },
        )?;

        Ok(Self {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id,
            resource_id,
            recipient_device_id,
            payload_cipher_suite,
            file_key_version,
            wrapped_key,
        })
    }

    /// Verifies caller-expected workspace, resource, and device context against the envelope,
    /// validates version/scope metadata, and unwraps the file DEK into a pinned [`SecretBuffer`].
    pub fn unwrap(
        &self,
        client_privkey: &X25519SecretKey,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported FileKeyEnvelope version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_non_empty_id("expected_resource_id", expected_resource_id)?;
        validate_non_empty_id("expected_device_id", expected_device_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;
        validate_expected_id("resource_id", expected_resource_id, &self.resource_id)?;
        validate_expected_id(
            "recipient_device_id",
            expected_device_id,
            &self.recipient_device_id,
        )?;
        if self.wrapped_key.scope != EnvelopeScope::File {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "expected file envelope scope, got {}",
                self.wrapped_key.scope
            )));
        }
        if self.wrapped_key.key_version != self.file_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(
                "file_key_version mismatch between outer descriptor and inner envelope".to_owned(),
            ));
        }

        let aad = build_file_context_aad(
            self.format_version,
            expected_workspace_id,
            expected_resource_id,
            expected_device_id,
            self.payload_cipher_suite,
            self.file_key_version,
        );
        unwrap_key_with_policy(&self.wrapped_key, client_privkey, &aad, policy)
    }

    /// Wraps a per-file 256-bit `dek` for a hybrid `X25519 + ML-KEM-768` `recipient_pubkey`,
    /// binding workspace, resource, recipient device, payload cipher suite, and key version
    /// into canonical hybrid AAD.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_hybrid(
        dek: &SecretBuffer,
        workspace_id: impl Into<String>,
        resource_id: impl Into<String>,
        recipient_device_id: impl Into<String>,
        payload_cipher_suite: CipherSuite,
        file_key_version: u32,
        algorithm: KeyWrapAlgorithm,
        recipient_pubkey: &HybridPublicKey,
    ) -> Result<Self, CryptoError> {
        let workspace_id = workspace_id.into();
        let resource_id = resource_id.into();
        let recipient_device_id = recipient_device_id.into();
        validate_non_empty_id("workspace_id", &workspace_id)?;
        validate_non_empty_id("resource_id", &resource_id)?;
        validate_non_empty_id("recipient_device_id", &recipient_device_id)?;
        if file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "file_key_version must be >= 1".to_owned(),
            ));
        }

        let aad = build_file_context_aad(
            KEY_ENVELOPE_VERSION,
            &workspace_id,
            &resource_id,
            &recipient_device_id,
            payload_cipher_suite,
            file_key_version,
        );
        let wrapped_key = wrap_key_hybrid_with_options(
            dek,
            recipient_pubkey,
            WrapOptions {
                algorithm,
                scope: EnvelopeScope::File,
                key_version: file_key_version,
                aad: &aad,
                lock_policy: Some(dek.policy()),
            },
        )?;

        Ok(Self {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id,
            resource_id,
            recipient_device_id,
            payload_cipher_suite,
            file_key_version,
            wrapped_key,
        })
    }

    /// Verifies caller-expected workspace, resource, and device context against the hybrid
    /// envelope and unwraps the file DEK into a swap-pinned [`SecretBuffer`].
    pub fn unwrap_hybrid(
        &self,
        client_keypair: &HybridClientKeyPair,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported FileKeyEnvelope version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_non_empty_id("expected_resource_id", expected_resource_id)?;
        validate_non_empty_id("expected_device_id", expected_device_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;
        validate_expected_id("resource_id", expected_resource_id, &self.resource_id)?;
        validate_expected_id(
            "recipient_device_id",
            expected_device_id,
            &self.recipient_device_id,
        )?;
        if self.wrapped_key.scope != EnvelopeScope::File {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "expected file envelope scope, got {}",
                self.wrapped_key.scope
            )));
        }
        if self.wrapped_key.key_version != self.file_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(
                "file_key_version mismatch between outer descriptor and inner envelope".to_owned(),
            ));
        }

        let aad = build_file_context_aad(
            self.format_version,
            expected_workspace_id,
            expected_resource_id,
            expected_device_id,
            self.payload_cipher_suite,
            self.file_key_version,
        );
        unwrap_key_hybrid_with_policy(&self.wrapped_key, client_keypair, &aad, policy)
    }

    /// Fail-closed version-pinned hybrid unwrap verifying expected `workspace_id`,
    /// `resource_id`, `device_id`, and `file_key_version` before performing KEM
    /// decapsulation and AEAD decryption.
    pub fn unwrap_hybrid_expected(
        &self,
        client_keypair: &HybridClientKeyPair,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
        expected_file_key_version: u32,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if expected_file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "expected file_key_version must be >= 1".to_owned(),
            ));
        }
        if self.file_key_version != expected_file_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "file_key_version mismatch: expected {expected_file_key_version}, envelope contained {}",
                self.file_key_version
            )));
        }
        self.unwrap_hybrid(
            client_keypair,
            expected_workspace_id,
            expected_resource_id,
            expected_device_id,
            policy,
        )
    }

    fn validate_context_and_build_aad(
        &self,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported FileKeyEnvelope version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_non_empty_id("expected_resource_id", expected_resource_id)?;
        validate_non_empty_id("expected_device_id", expected_device_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;
        validate_expected_id("resource_id", expected_resource_id, &self.resource_id)?;
        validate_expected_id(
            "recipient_device_id",
            expected_device_id,
            &self.recipient_device_id,
        )?;
        if self.wrapped_key.scope != EnvelopeScope::File {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "expected file envelope scope, got {}",
                self.wrapped_key.scope
            )));
        }
        if self.wrapped_key.key_version != self.file_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(
                "file_key_version mismatch between outer descriptor and inner envelope".to_owned(),
            ));
        }

        Ok(build_file_context_aad(
            self.format_version,
            expected_workspace_id,
            expected_resource_id,
            expected_device_id,
            self.payload_cipher_suite,
            self.file_key_version,
        ))
    }

    /// Unwraps a classical X25519 file key envelope directly from Keystore v3's single
    /// 128-byte packed [`SecretBuffer`] without allocating extra keypair pages.
    pub fn unwrap_from_packed_v3(
        &self,
        packed_secret: &SecretBuffer,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        let aad = self.validate_context_and_build_aad(
            expected_workspace_id,
            expected_resource_id,
            expected_device_id,
        )?;
        unwrap_key_from_packed_v3_with_policy(&self.wrapped_key, packed_secret, &aad, policy)
    }

    /// Unwraps a hybrid `X25519 + ML-KEM-768` file key envelope directly from Keystore v3's
    /// single 128-byte packed [`SecretBuffer`] without allocating extra keypair pages.
    pub fn unwrap_hybrid_from_packed_v3(
        &self,
        packed_secret: &SecretBuffer,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        let aad = self.validate_context_and_build_aad(
            expected_workspace_id,
            expected_resource_id,
            expected_device_id,
        )?;
        unwrap_key_hybrid_from_packed_v3_with_policy(&self.wrapped_key, packed_secret, &aad, policy)
    }

    /// Fail-closed version-pinned hybrid unwrap directly from Keystore v3's single
    /// 128-byte packed [`SecretBuffer`].
    pub fn unwrap_hybrid_expected_from_packed_v3(
        &self,
        packed_secret: &SecretBuffer,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_device_id: &str,
        expected_file_key_version: u32,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if expected_file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "expected file_key_version must be >= 1".to_owned(),
            ));
        }
        if self.file_key_version != expected_file_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "file_key_version mismatch: expected {expected_file_key_version}, envelope contained {}",
                self.file_key_version
            )));
        }
        self.unwrap_hybrid_from_packed_v3(
            packed_secret,
            expected_workspace_id,
            expected_resource_id,
            expected_device_id,
            policy,
        )
    }
}

/// Hierarchical file key envelope sealing a per-file DEK under a symmetric Workspace Key (WKEK)
/// so workspace members who already unwrapped a [`WorkspaceKeyEnvelope`] can derive/open
/// document DEKs without O(devices * files) asymmetric envelopes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceFileKeyEnvelope {
    /// Envelope structure version (`KEY_ENVELOPE_VERSION`).
    pub format_version: u16,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque document/resource identifier.
    pub resource_id: String,
    /// Symmetric AEAD suite used to wrap `wrapped_dek_ciphertext` under the workspace key.
    #[serde(with = "cipher_suite_wire_serde")]
    pub wrap_cipher_suite: CipherSuite,
    /// Symmetric AEAD suite used to encrypt the underlying document payload.
    #[serde(with = "cipher_suite_wire_serde")]
    pub payload_cipher_suite: CipherSuite,
    /// Workspace key version (`>= 1`) under which this DEK was wrapped.
    pub workspace_key_version: u32,
    /// Per-file DEK version (`>= 1`).
    pub file_key_version: u32,
    /// 12-byte AEAD nonce.
    pub nonce: Vec<u8>,
    /// Authenticated wrapped DEK ciphertext (`KEY_LEN + TAG_LEN` bytes).
    pub wrapped_dek_ciphertext: Vec<u8>,
}

impl WorkspaceFileKeyEnvelope {
    /// Symmetrically wraps a 256-bit file `dek` under a 256-bit `workspace_key` with AAD binding,
    /// preserving the stricter [`MemoryLockPolicy`] of `dek` and `workspace_key` for all intermediates.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap(
        dek: &SecretBuffer,
        workspace_key: &SecretBuffer,
        workspace_id: impl Into<String>,
        resource_id: impl Into<String>,
        wrap_cipher_suite: CipherSuite,
        payload_cipher_suite: CipherSuite,
        workspace_key_version: u32,
        file_key_version: u32,
    ) -> Result<Self, CryptoError> {
        let workspace_id = workspace_id.into();
        let resource_id = resource_id.into();
        validate_non_empty_id("workspace_id", &workspace_id)?;
        validate_non_empty_id("resource_id", &resource_id)?;
        if workspace_key_version == 0 || file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version and file_key_version must be >= 1".to_owned(),
            ));
        }

        let dek_bytes = dek.try_as_array::<KEY_LEN>()?;
        let _ = workspace_key.try_as_array::<KEY_LEN>()?;
        let effective_policy = dek.policy().strictest(workspace_key.policy());

        // Domain-separate a dedicated wrapping subkey from the workspace key via HKDF-SHA256.
        let subkey = derive_subkey(
            workspace_key,
            Some(WORKSPACE_FILE_WRAP_DOMAIN),
            resource_id.as_bytes(),
            KEY_LEN,
            effective_policy,
        )?;

        let aad = build_workspace_file_aad(
            KEY_ENVELOPE_VERSION,
            &workspace_id,
            &resource_id,
            wrap_cipher_suite,
            payload_cipher_suite,
            workspace_key_version,
            file_key_version,
        );

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let mut seal_buf = SecretBuffer::with_policy(dek_bytes, effective_policy)?;
        let alg = cipher_suite_to_wrap_alg(wrap_cipher_suite);
        let tag = aead_encrypt_in_place(alg, &subkey, &nonce, &aad, seal_buf.as_mut_slice())?;

        let mut wrapped_dek_ciphertext = Vec::with_capacity(KEY_LEN + TAG_LEN);
        wrapped_dek_ciphertext.extend_from_slice(seal_buf.as_slice());
        wrapped_dek_ciphertext.extend_from_slice(&tag);

        Ok(Self {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id,
            resource_id,
            wrap_cipher_suite,
            payload_cipher_suite,
            workspace_key_version,
            file_key_version,
            nonce: nonce.to_vec(),
            wrapped_dek_ciphertext,
        })
    }

    /// Verifies caller-expected workspace and resource context against the envelope and
    /// unwraps the per-file DEK using `workspace_key` into a swap-pinned [`SecretBuffer`].
    pub fn unwrap(
        &self,
        workspace_key: &SecretBuffer,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported WorkspaceFileKeyEnvelope version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_non_empty_id("expected_resource_id", expected_resource_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;
        validate_expected_id("resource_id", expected_resource_id, &self.resource_id)?;
        if self.workspace_key_version == 0 || self.file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version and file_key_version must be >= 1".to_owned(),
            ));
        }
        if self.nonce.len() != NONCE_LEN {
            return Err(CryptoError::InvalidNonceLength {
                expected: NONCE_LEN,
                actual: self.nonce.len(),
            });
        }
        if self.wrapped_dek_ciphertext.len() != KEY_LEN + TAG_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }
        let _ = workspace_key.try_as_array::<KEY_LEN>()?;
        let intermediate_policy = policy.strictest(workspace_key.policy());

        let subkey = derive_subkey(
            workspace_key,
            Some(WORKSPACE_FILE_WRAP_DOMAIN),
            expected_resource_id.as_bytes(),
            KEY_LEN,
            intermediate_policy,
        )?;

        let aad = build_workspace_file_aad(
            self.format_version,
            expected_workspace_id,
            expected_resource_id,
            self.wrap_cipher_suite,
            self.payload_cipher_suite,
            self.workspace_key_version,
            self.file_key_version,
        );

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&self.nonce);

        let (ct_body, tag_slice) = self.wrapped_dek_ciphertext.split_at(KEY_LEN);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(tag_slice);

        let mut unwrapped = SecretBuffer::with_policy(ct_body, policy)?;
        let alg = cipher_suite_to_wrap_alg(self.wrap_cipher_suite);
        aead_decrypt_in_place(alg, &subkey, &nonce, &aad, unwrapped.as_mut_slice(), &tag)?;

        Ok(unwrapped)
    }

    /// Fail-closed version-pinned unwrap verifying expected `workspace_id`, `resource_id`,
    /// `workspace_key_version`, and `file_key_version` before performing AEAD decryption.
    ///
    /// Prevents a compromised server from substituting a valid older-version wrapped DEK
    /// envelope.
    pub fn unwrap_expected(
        &self,
        workspace_key: &SecretBuffer,
        expected_workspace_id: &str,
        expected_resource_id: &str,
        expected_workspace_key_version: u32,
        expected_file_key_version: u32,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        if expected_workspace_key_version == 0 || expected_file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "expected workspace_key_version and file_key_version must be >= 1".to_owned(),
            ));
        }
        if self.workspace_key_version != expected_workspace_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "workspace_key_version mismatch: expected {expected_workspace_key_version}, envelope contained {}",
                self.workspace_key_version
            )));
        }
        if self.file_key_version != expected_file_key_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "file_key_version mismatch: expected {expected_file_key_version}, envelope contained {}",
                self.file_key_version
            )));
        }
        self.unwrap(
            workspace_key,
            expected_workspace_id,
            expected_resource_id,
            policy,
        )
    }

    /// Returns the canonical domain-separated AEAD Associated Data (AAD) bytes bound to this
    /// wrapped DEK envelope.
    #[must_use]
    pub fn canonical_aad(&self) -> Vec<u8> {
        build_workspace_file_aad(
            self.format_version,
            &self.workspace_id,
            &self.resource_id,
            self.wrap_cipher_suite,
            self.payload_cipher_suite,
            self.workspace_key_version,
            self.file_key_version,
        )
    }

    /// Splits `wrapped_dek_ciphertext` (`KEY_LEN + TAG_LEN` bytes) into detached
    /// `(ciphertext_body, integrity_tag)` references for server persistence/wire DTOs.
    pub fn split_ciphertext_and_tag(&self) -> Result<(&[u8], &[u8; TAG_LEN]), CryptoError> {
        if self.wrapped_dek_ciphertext.len() != KEY_LEN + TAG_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }
        let (ct_body, tag_slice) = self.wrapped_dek_ciphertext.split_at(KEY_LEN);
        let tag_ref: &[u8; TAG_LEN] = tag_slice
            .try_into()
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok((ct_body, tag_ref))
    }

    /// Reconstructs a [`WorkspaceFileKeyEnvelope`] from detached wire/persistence components
    /// (`nonce`, 32-byte `ciphertext_body`, 16-byte `integrity_tag`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_detached_parts(
        workspace_id: impl Into<String>,
        resource_id: impl Into<String>,
        wrap_cipher_suite: CipherSuite,
        payload_cipher_suite: CipherSuite,
        workspace_key_version: u32,
        file_key_version: u32,
        nonce: [u8; NONCE_LEN],
        ciphertext_body: &[u8],
        integrity_tag: [u8; TAG_LEN],
    ) -> Result<Self, CryptoError> {
        let workspace_id = workspace_id.into();
        let resource_id = resource_id.into();
        validate_non_empty_id("workspace_id", &workspace_id)?;
        validate_non_empty_id("resource_id", &resource_id)?;
        if workspace_key_version == 0 || file_key_version == 0 {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace_key_version and file_key_version must be >= 1".to_owned(),
            ));
        }
        if ciphertext_body.len() != KEY_LEN {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "wrapped DEK ciphertext body must be {KEY_LEN} bytes, got {}",
                ciphertext_body.len()
            )));
        }

        let mut wrapped_dek_ciphertext = Vec::with_capacity(KEY_LEN + TAG_LEN);
        wrapped_dek_ciphertext.extend_from_slice(ciphertext_body);
        wrapped_dek_ciphertext.extend_from_slice(&integrity_tag);

        Ok(Self {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id,
            resource_id,
            wrap_cipher_suite,
            payload_cipher_suite,
            workspace_key_version,
            file_key_version,
            nonce: nonce.to_vec(),
            wrapped_dek_ciphertext,
        })
    }
}

impl fmt::Debug for WorkspaceFileKeyEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceFileKeyEnvelope")
            .field("format_version", &self.format_version)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("wrap_cipher_suite", &self.wrap_cipher_suite)
            .field("payload_cipher_suite", &self.payload_cipher_suite)
            .field("workspace_key_version", &self.workspace_key_version)
            .field("file_key_version", &self.file_key_version)
            .field("nonce_len", &self.nonce.len())
            .field(
                "wrapped_dek_ciphertext_len",
                &self.wrapped_dek_ciphertext.len(),
            )
            .finish()
    }
}

/// Semantic alias for [`WorkspaceFileKeyEnvelope`] representing a single `O(1)` `WKEK -> DEK`
/// wrapped document key for team-pool resources.
pub type WorkspaceWrappedDek = WorkspaceFileKeyEnvelope;

/// Authenticated historical workspace-key chain link sealing a prior `WKEK(wrapped_wk_version)`
/// under a newer `WKEK(parent_wk_version)` (`parent_wk_version > wrapped_wk_version >= 1`).
///
/// Stored strictly inside the AEAD-encrypted [`crate::WorkspaceManifest`] so remaining
/// teammates holding the latest `WKEK` can resolve older `wk_version` keys in `O(1)` pinned
/// memory pages without eagerly re-encrypting every document blob on member revocation.
/// Never stores plaintext key material and redacts raw ciphertext/nonce bytes in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedWorkspaceKeyLink {
    /// Envelope structure version (`KEY_ENVELOPE_VERSION`).
    pub format_version: u16,
    /// Opaque workspace identifier owning both keys.
    pub workspace_id: String,
    /// Newer WKEK version (`>= 2`, strictly `> wrapped_wk_version`) that wraps the prior key.
    pub parent_wk_version: u32,
    /// Prior WKEK version (`>= 1`, strictly `< parent_wk_version`) sealed inside ciphertext.
    pub wrapped_wk_version: u32,
    /// Symmetric AEAD suite used to authenticate and wrap the prior WKEK.
    #[serde(with = "cipher_suite_wire_serde")]
    pub wrap_cipher_suite: CipherSuite,
    /// 12-byte fresh CSPRNG AEAD nonce.
    pub nonce: Vec<u8>,
    /// Authenticated wrapped prior WKEK ciphertext (`KEY_LEN + TAG_LEN` bytes).
    pub wrapped_wk_ciphertext: Vec<u8>,
}

impl WrappedWorkspaceKeyLink {
    /// Validates structural invariants of this key chain link (version ordering, non-empty
    /// workspace ID, exact nonce and ciphertext+tag lengths).
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.format_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported WrappedWorkspaceKeyLink version {} (expected {KEY_ENVELOPE_VERSION})",
                self.format_version
            )));
        }
        validate_non_empty_id("workspace_id", &self.workspace_id)?;
        if self.wrapped_wk_version == 0 || self.parent_wk_version <= self.wrapped_wk_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "invalid WKEK chain link versions: parent_wk_version ({}) must be > wrapped_wk_version ({}) >= 1",
                self.parent_wk_version, self.wrapped_wk_version
            )));
        }
        if self.nonce.len() != NONCE_LEN {
            return Err(CryptoError::InvalidNonceLength {
                expected: NONCE_LEN,
                actual: self.nonce.len(),
            });
        }
        if self.wrapped_wk_ciphertext.len() != KEY_LEN + TAG_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Returns the canonical domain-separated AEAD AAD bound to this WKEK chain link.
    #[must_use]
    pub fn canonical_aad(&self) -> Vec<u8> {
        build_workspace_key_chain_aad(
            self.format_version,
            self.wrap_cipher_suite,
            self.parent_wk_version,
            self.wrapped_wk_version,
            &self.workspace_id,
        )
    }

    /// Authenticates and wraps a prior 256-bit `prior_wkek` (`wrapped_wk_version`) under a
    /// newer 256-bit `parent_wkek` (`parent_wk_version`) strictly inside swap-pinned
    /// [`SecretBuffer`] memory preserving `MemoryLockPolicy::strictest`.
    pub fn wrap(
        prior_wkek: &SecretBuffer,
        parent_wkek: &SecretBuffer,
        workspace_id: impl Into<String>,
        wrapped_wk_version: u32,
        parent_wk_version: u32,
        wrap_cipher_suite: CipherSuite,
    ) -> Result<Self, CryptoError> {
        let workspace_id = workspace_id.into();
        validate_non_empty_id("workspace_id", &workspace_id)?;
        if wrapped_wk_version == 0 || parent_wk_version <= wrapped_wk_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "invalid WKEK chain link versions: parent_wk_version ({parent_wk_version}) must be > wrapped_wk_version ({wrapped_wk_version}) >= 1"
            )));
        }

        let prior_bytes = prior_wkek.try_as_array::<KEY_LEN>()?;
        let _ = parent_wkek.try_as_array::<KEY_LEN>()?;
        let effective_policy = prior_wkek.policy().strictest(parent_wkek.policy());

        let hkdf_info = build_workspace_key_chain_hkdf_info(
            parent_wk_version,
            wrapped_wk_version,
            &workspace_id,
        );
        let subkey = derive_subkey(
            parent_wkek,
            Some(WORKSPACE_KEY_CHAIN_WRAP_DOMAIN),
            &hkdf_info,
            KEY_LEN,
            effective_policy,
        )?;

        let aad = build_workspace_key_chain_aad(
            KEY_ENVELOPE_VERSION,
            wrap_cipher_suite,
            parent_wk_version,
            wrapped_wk_version,
            &workspace_id,
        );

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let mut seal_buf = SecretBuffer::with_policy(prior_bytes, effective_policy)?;
        let alg = cipher_suite_to_wrap_alg(wrap_cipher_suite);
        let tag = aead_encrypt_in_place(alg, &subkey, &nonce, &aad, seal_buf.as_mut_slice())?;

        let mut wrapped_wk_ciphertext = Vec::with_capacity(KEY_LEN + TAG_LEN);
        wrapped_wk_ciphertext.extend_from_slice(seal_buf.as_slice());
        wrapped_wk_ciphertext.extend_from_slice(&tag);

        Ok(Self {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id,
            parent_wk_version,
            wrapped_wk_version,
            wrap_cipher_suite,
            nonce: nonce.to_vec(),
            wrapped_wk_ciphertext,
        })
    }

    /// Verifies expected workspace and version metadata and unwraps the prior `WKEK` directly
    /// into a swap-pinned [`SecretBuffer`] under `policy`.
    pub fn unwrap(
        &self,
        parent_wkek: &SecretBuffer,
        expected_workspace_id: &str,
        expected_parent_wk_version: u32,
        expected_wrapped_wk_version: Option<u32>,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        self.validate()?;
        validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
        validate_expected_id("workspace_id", expected_workspace_id, &self.workspace_id)?;

        if expected_parent_wk_version < 2 || self.parent_wk_version != expected_parent_wk_version {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "parent_wk_version mismatch: expected {expected_parent_wk_version}, link contained {}",
                self.parent_wk_version
            )));
        }
        if let Some(expected_wrapped) = expected_wrapped_wk_version {
            if expected_wrapped == 0 || self.wrapped_wk_version != expected_wrapped {
                return Err(CryptoError::EnvelopeValidationFailed(format!(
                    "wrapped_wk_version mismatch: expected {expected_wrapped}, link contained {}",
                    self.wrapped_wk_version
                )));
            }
        }

        let _ = parent_wkek.try_as_array::<KEY_LEN>()?;
        let intermediate_policy = policy.strictest(parent_wkek.policy());

        let hkdf_info = build_workspace_key_chain_hkdf_info(
            self.parent_wk_version,
            self.wrapped_wk_version,
            expected_workspace_id,
        );
        let subkey = derive_subkey(
            parent_wkek,
            Some(WORKSPACE_KEY_CHAIN_WRAP_DOMAIN),
            &hkdf_info,
            KEY_LEN,
            intermediate_policy,
        )?;

        let aad = build_workspace_key_chain_aad(
            self.format_version,
            self.wrap_cipher_suite,
            self.parent_wk_version,
            self.wrapped_wk_version,
            expected_workspace_id,
        );

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&self.nonce);

        let (ct_body, tag_slice) = self.wrapped_wk_ciphertext.split_at(KEY_LEN);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(tag_slice);

        let mut unwrapped = SecretBuffer::with_policy(ct_body, policy)?;
        let alg = cipher_suite_to_wrap_alg(self.wrap_cipher_suite);
        aead_decrypt_in_place(alg, &subkey, &nonce, &aad, unwrapped.as_mut_slice(), &tag)?;

        Ok(unwrapped)
    }
}

impl Zeroize for WrappedWorkspaceKeyLink {
    fn zeroize(&mut self) {
        self.format_version.zeroize();
        self.workspace_id.zeroize();
        self.parent_wk_version.zeroize();
        self.wrapped_wk_version.zeroize();
        self.nonce.zeroize();
        self.wrapped_wk_ciphertext.zeroize();
    }
}

impl fmt::Debug for WrappedWorkspaceKeyLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedWorkspaceKeyLink")
            .field("format_version", &self.format_version)
            .field("workspace_id", &self.workspace_id)
            .field("parent_wk_version", &self.parent_wk_version)
            .field("wrapped_wk_version", &self.wrapped_wk_version)
            .field("wrap_cipher_suite", &self.wrap_cipher_suite)
            .field("nonce_len", &self.nonce.len())
            .field(
                "wrapped_wk_ciphertext_len",
                &self.wrapped_wk_ciphertext.len(),
            )
            .finish()
    }
}

/// Resolves a target historical (or current) `WKEK` version (`1 <= target_wk_version <=
/// current_wk_version`) from `current_wkek` and an authenticated slice of
/// [`WrappedWorkspaceKeyLink`] entries using `O(1)` simultaneous swap-pinned memory pages.
///
/// Each intermediate [`SecretBuffer`] is dropped and zeroized immediately upon stepping to
/// the next version, ensuring constant pinned-page pressure regardless of chain length
/// (bounded by [`MAX_WORKSPACE_KEY_CHAIN_LINKS`]).
pub fn resolve_workspace_key_version(
    current_wkek: &SecretBuffer,
    current_wk_version: u32,
    target_wk_version: u32,
    expected_workspace_id: &str,
    links: &[WrappedWorkspaceKeyLink],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    validate_non_empty_id("expected_workspace_id", expected_workspace_id)?;
    if current_wk_version == 0 || target_wk_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "current_wk_version and target_wk_version must be >= 1".to_owned(),
        ));
    }
    if target_wk_version > current_wk_version {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "target_wk_version ({target_wk_version}) exceeds current_wk_version ({current_wk_version})"
        )));
    }
    if links.len() > MAX_WORKSPACE_KEY_CHAIN_LINKS {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "workspace key chain exceeds maximum allowed links ({MAX_WORKSPACE_KEY_CHAIN_LINKS})"
        )));
    }

    // Fail-closed structural validation across all provided links to reject cycles, duplicate
    // pairs, or corrupted entries (evaluated even when `target_wk_version == current_wk_version`).
    let mut seen_pairs: BTreeSet<(&str, u32, u32)> = BTreeSet::new();
    for link in links {
        link.validate()?;
        if !seen_pairs.insert((
            link.workspace_id.as_str(),
            link.parent_wk_version,
            link.wrapped_wk_version,
        )) {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "duplicate WKEK chain link v{} -> v{} in workspace `{}`",
                link.parent_wk_version, link.wrapped_wk_version, link.workspace_id
            )));
        }
    }

    let current_bytes = current_wkek.try_as_array::<KEY_LEN>()?;
    if target_wk_version == current_wk_version {
        return SecretBuffer::with_policy(current_bytes, policy);
    }

    let planned_link_indices = plan_workspace_key_chain_path(
        current_wk_version,
        target_wk_version,
        expected_workspace_id,
        links,
    )?;

    let intermediate_policy = policy.strictest(current_wkek.policy());
    let mut cursor_version = current_wk_version;
    let mut owned_intermediate: Option<SecretBuffer> = None;

    for link_idx in planned_link_indices {
        let next_link = &links[link_idx];
        let next_step_policy = if next_link.wrapped_wk_version == target_wk_version {
            policy
        } else {
            intermediate_policy
        };

        let parent_ref = owned_intermediate.as_ref().unwrap_or(current_wkek);
        let unwrapped_next = next_link.unwrap(
            parent_ref,
            expected_workspace_id,
            cursor_version,
            Some(next_link.wrapped_wk_version),
            next_step_policy,
        )?;

        // Immediately drop and zeroize the previous intermediate key before advancing.
        owned_intermediate = Some(unwrapped_next);
        cursor_version = next_link.wrapped_wk_version;
    }

    owned_intermediate.ok_or_else(|| {
        CryptoError::EnvelopeValidationFailed(
            "workspace key chain resolution terminated without target key".to_owned(),
        )
    })
}

/// Plans the shortest downward edge sequence over link metadata only (zero `SecretBuffer`
/// allocations, bounded by `MAX_WORKSPACE_KEY_CHAIN_LINKS`) so sparse shortcut DAGs with
/// dead-end branches never trap resolution while preserving `O(1)` pinned pages during unwrap.
fn plan_workspace_key_chain_path(
    current_wk_version: u32,
    target_wk_version: u32,
    expected_workspace_id: &str,
    links: &[WrappedWorkspaceKeyLink],
) -> Result<Vec<usize>, CryptoError> {
    let mut outgoing: BTreeMap<u32, Vec<(u32, usize)>> = BTreeMap::new();
    for (idx, link) in links.iter().enumerate() {
        if link.workspace_id == expected_workspace_id
            && link.parent_wk_version <= current_wk_version
            && link.wrapped_wk_version < link.parent_wk_version
            && link.wrapped_wk_version >= target_wk_version
        {
            outgoing
                .entry(link.parent_wk_version)
                .or_default()
                .push((link.wrapped_wk_version, idx));
        }
    }
    for edges in outgoing.values_mut() {
        edges.sort_by_key(|&(wrapped_ver, _)| wrapped_ver);
    }

    let mut queue: VecDeque<u32> = VecDeque::new();
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    let mut predecessor: BTreeMap<u32, (u32, usize)> = BTreeMap::new();
    visited.insert(current_wk_version);
    queue.push_back(current_wk_version);

    'bfs: while let Some(version) = queue.pop_front() {
        if let Some(edges) = outgoing.get(&version) {
            for &(next_version, link_idx) in edges {
                if visited.insert(next_version) {
                    predecessor.insert(next_version, (version, link_idx));
                    if next_version == target_wk_version {
                        break 'bfs;
                    }
                    queue.push_back(next_version);
                }
            }
        }
    }

    if !predecessor.contains_key(&target_wk_version) {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "missing WKEK chain link path from v{current_wk_version} toward v{target_wk_version} in workspace `{expected_workspace_id}`"
        )));
    }

    let mut planned_link_indices: Vec<usize> = Vec::new();
    let mut backtrack_version = target_wk_version;
    while backtrack_version != current_wk_version {
        if planned_link_indices.len() >= MAX_WORKSPACE_KEY_CHAIN_LINKS {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace key chain resolution exceeded maximum hop limit".to_owned(),
            ));
        }
        let &(parent_version, link_idx) = predecessor.get(&backtrack_version).ok_or_else(|| {
            CryptoError::EnvelopeValidationFailed(format!(
                "missing WKEK chain predecessor for v{backtrack_version} in workspace `{expected_workspace_id}`"
            ))
        })?;
        planned_link_indices.push(link_idx);
        backtrack_version = parent_version;
    }
    planned_link_indices.reverse();
    Ok(planned_link_indices)
}

const fn cipher_suite_to_wrap_alg(suite: CipherSuite) -> KeyWrapAlgorithm {
    match suite {
        CipherSuite::Aes256Gcm => KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        CipherSuite::ChaCha20Poly1305 => KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
    }
}

fn validate_non_empty_id(field: &'static str, value: &str) -> Result<(), CryptoError> {
    if value.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

fn validate_expected_id(
    field: &'static str,
    expected: &str,
    actual: &str,
) -> Result<(), CryptoError> {
    validate_non_empty_id(field, actual)?;
    if actual != expected {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "{field} mismatch: expected `{expected}`, envelope contained `{actual}`"
        )));
    }
    Ok(())
}

pub(crate) fn append_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len_u64.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn derive_kem_wrapping_key(
    shared_secret: &SecretBuffer,
    envelope_version: u16,
    algorithm: KeyWrapAlgorithm,
    scope: EnvelopeScope,
    ephemeral_public: &X25519PublicKey,
    recipient_public: &X25519PublicKey,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let mut info = Vec::with_capacity(KEM_HKDF_LABEL.len() + 4 + 64);
    info.extend_from_slice(KEM_HKDF_LABEL);
    info.extend_from_slice(&envelope_version.to_be_bytes());
    info.push(algorithm.id());
    info.push(scope.id());
    info.extend_from_slice(ephemeral_public.as_bytes());
    info.extend_from_slice(recipient_public.as_bytes());

    derive_subkey(shared_secret, Some(KEM_HKDF_SALT), &info, KEY_LEN, policy)
}

#[allow(clippy::too_many_arguments)]
fn derive_hybrid_kem_wrapping_key(
    combined_ikm: &SecretBuffer,
    envelope_version: u16,
    algorithm: KeyWrapAlgorithm,
    scope: EnvelopeScope,
    ct_mlkem_sha256: &[u8; 32],
    pk_mlkem_sha256: &[u8; 32],
    ephemeral_x25519_public: &X25519PublicKey,
    recipient_x25519_public: &X25519PublicKey,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let mut info = Vec::with_capacity(HYBRID_KEM_HKDF_LABEL.len() + 2 + 1 + 1 + 32 + 32 + 32 + 32);
    info.extend_from_slice(HYBRID_KEM_HKDF_LABEL);
    info.extend_from_slice(&envelope_version.to_be_bytes());
    info.push(algorithm.id());
    info.push(scope.id());
    info.extend_from_slice(ct_mlkem_sha256);
    info.extend_from_slice(pk_mlkem_sha256);
    info.extend_from_slice(ephemeral_x25519_public.as_bytes());
    info.extend_from_slice(recipient_x25519_public.as_bytes());

    derive_subkey(
        combined_ikm,
        Some(HYBRID_KEM_HKDF_SALT),
        &info,
        KEY_LEN,
        policy,
    )
}

fn build_envelope_aad(
    envelope_version: u16,
    algorithm: KeyWrapAlgorithm,
    scope: EnvelopeScope,
    key_version: u32,
    ephemeral_public: &X25519PublicKey,
    recipient_public: &X25519PublicKey,
    caller_aad: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(ENVELOPE_AAD_DOMAIN.len() + 2 + 2 + 4 + 64 + 8 + caller_aad.len());
    out.extend_from_slice(ENVELOPE_AAD_DOMAIN);
    out.extend_from_slice(&envelope_version.to_be_bytes());
    out.push(algorithm.id());
    out.push(scope.id());
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(ephemeral_public.as_bytes());
    out.extend_from_slice(recipient_public.as_bytes());
    append_len_prefixed(&mut out, caller_aad);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_hybrid_envelope_aad(
    envelope_version: u16,
    algorithm: KeyWrapAlgorithm,
    scope: EnvelopeScope,
    key_version: u32,
    ephemeral_x25519_public: &X25519PublicKey,
    recipient_x25519_public: &X25519PublicKey,
    ct_mlkem_sha256: &[u8; 32],
    pk_mlkem_sha256: &[u8; 32],
    caller_aad: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(ENVELOPE_AAD_DOMAIN.len() + 2 + 2 + 4 + 128 + 8 + caller_aad.len());
    out.extend_from_slice(ENVELOPE_AAD_DOMAIN);
    out.extend_from_slice(&envelope_version.to_be_bytes());
    out.push(algorithm.id());
    out.push(scope.id());
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(ephemeral_x25519_public.as_bytes());
    out.extend_from_slice(recipient_x25519_public.as_bytes());
    out.extend_from_slice(ct_mlkem_sha256);
    out.extend_from_slice(pk_mlkem_sha256);
    append_len_prefixed(&mut out, caller_aad);
    out
}

fn build_workspace_context_aad(
    format_version: u16,
    workspace_id: &str,
    recipient_device_id: &str,
    workspace_key_version: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        WORKSPACE_AAD_DOMAIN.len() + 6 + 16 + workspace_id.len() + recipient_device_id.len(),
    );
    out.extend_from_slice(WORKSPACE_AAD_DOMAIN);
    out.extend_from_slice(&format_version.to_be_bytes());
    out.extend_from_slice(&workspace_key_version.to_be_bytes());
    append_len_prefixed(&mut out, workspace_id.as_bytes());
    append_len_prefixed(&mut out, recipient_device_id.as_bytes());
    out
}

fn build_file_context_aad(
    format_version: u16,
    workspace_id: &str,
    resource_id: &str,
    recipient_device_id: &str,
    payload_cipher_suite: CipherSuite,
    file_key_version: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        FILE_AAD_DOMAIN.len()
            + 7
            + 24
            + workspace_id.len()
            + resource_id.len()
            + recipient_device_id.len(),
    );
    out.extend_from_slice(FILE_AAD_DOMAIN);
    out.extend_from_slice(&format_version.to_be_bytes());
    out.push(payload_cipher_suite.id());
    out.extend_from_slice(&file_key_version.to_be_bytes());
    append_len_prefixed(&mut out, workspace_id.as_bytes());
    append_len_prefixed(&mut out, resource_id.as_bytes());
    append_len_prefixed(&mut out, recipient_device_id.as_bytes());
    out
}

fn build_workspace_file_aad(
    format_version: u16,
    workspace_id: &str,
    resource_id: &str,
    wrap_cipher_suite: CipherSuite,
    payload_cipher_suite: CipherSuite,
    workspace_key_version: u32,
    file_key_version: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        WORKSPACE_FILE_WRAP_DOMAIN.len() + 12 + 16 + workspace_id.len() + resource_id.len(),
    );
    out.extend_from_slice(WORKSPACE_FILE_WRAP_DOMAIN);
    out.extend_from_slice(&format_version.to_be_bytes());
    out.push(wrap_cipher_suite.id());
    out.push(payload_cipher_suite.id());
    out.extend_from_slice(&workspace_key_version.to_be_bytes());
    out.extend_from_slice(&file_key_version.to_be_bytes());
    append_len_prefixed(&mut out, workspace_id.as_bytes());
    append_len_prefixed(&mut out, resource_id.as_bytes());
    out
}

fn build_workspace_key_chain_hkdf_info(
    parent_wk_version: u32,
    wrapped_wk_version: u32,
    workspace_id: &str,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(8 + 8 + workspace_id.len());
    info.extend_from_slice(&parent_wk_version.to_be_bytes());
    info.extend_from_slice(&wrapped_wk_version.to_be_bytes());
    append_len_prefixed(&mut info, workspace_id.as_bytes());
    info
}

fn build_workspace_key_chain_aad(
    format_version: u16,
    wrap_cipher_suite: CipherSuite,
    parent_wk_version: u32,
    wrapped_wk_version: u32,
    workspace_id: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        WORKSPACE_KEY_CHAIN_WRAP_DOMAIN.len() + 2 + 1 + 4 + 4 + 8 + workspace_id.len(),
    );
    out.extend_from_slice(WORKSPACE_KEY_CHAIN_WRAP_DOMAIN);
    out.extend_from_slice(&format_version.to_be_bytes());
    out.push(wrap_cipher_suite.id());
    out.extend_from_slice(&parent_wk_version.to_be_bytes());
    out.extend_from_slice(&wrapped_wk_version.to_be_bytes());
    append_len_prefixed(&mut out, workspace_id.as_bytes());
    out
}

fn aead_encrypt_in_place(
    algorithm: KeyWrapAlgorithm,
    key: &SecretBuffer,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], CryptoError> {
    let key_bytes = key.try_as_array::<KEY_LEN>()?;
    let nonce_ga = Nonce::from_slice(nonce);

    match algorithm {
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key_bytes).map_err(|_| {
                CryptoError::InvalidKeyLength {
                    expected: KEY_LEN,
                    actual: key_bytes.len(),
                }
            })?;
            let tag = cipher
                .encrypt_in_place_detached(nonce_ga, aad, buffer)
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            let mut out = [0u8; TAG_LEN];
            out.copy_from_slice(tag.as_slice());
            Ok(out)
        }
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key_bytes).map_err(|_| {
                CryptoError::InvalidKeyLength {
                    expected: KEY_LEN,
                    actual: key_bytes.len(),
                }
            })?;
            let tag = cipher
                .encrypt_in_place_detached(nonce_ga, aad, buffer)
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            let mut out = [0u8; TAG_LEN];
            out.copy_from_slice(tag.as_slice());
            Ok(out)
        }
    }
}

fn aead_decrypt_in_place(
    algorithm: KeyWrapAlgorithm,
    key: &SecretBuffer,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), CryptoError> {
    let key_bytes = key.try_as_array::<KEY_LEN>()?;
    let nonce_ga = Nonce::from_slice(nonce);
    let tag_ga = Tag::from_slice(tag);

    match algorithm {
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key_bytes).map_err(|_| {
                CryptoError::InvalidKeyLength {
                    expected: KEY_LEN,
                    actual: key_bytes.len(),
                }
            })?;
            cipher
                .decrypt_in_place_detached(nonce_ga, aad, buffer, tag_ga)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key_bytes).map_err(|_| {
                CryptoError::InvalidKeyLength {
                    expected: KEY_LEN,
                    actual: key_bytes.len(),
                }
            })?;
            cipher
                .decrypt_in_place_detached(nonce_ga, aad, buffer, tag_ga)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PurgeRegistry;

    fn fast_test_kdf_params() -> KdfParams {
        // Lightweight valid Argon2id parameters (8 MiB, 1 pass, 1 lane) for fast unit tests.
        KdfParams::new(8_192, 1, 1).unwrap()
    }

    #[test]
    fn client_master_key_and_deterministic_keypair_derivation_round_trip_and_domain_separate() {
        let salt = b"veil-unique-user-salt-01";
        let params = fast_test_kdf_params();

        let mk1 = derive_master_key(
            b"correct-horse-battery-staple",
            salt,
            &params,
            MemoryLockPolicy::Required,
        )
        .unwrap();
        let mk2 = derive_master_key(
            b"correct-horse-battery-staple",
            salt,
            &params,
            MemoryLockPolicy::Required,
        )
        .unwrap();
        let mk_other_pass = derive_master_key(
            b"different-passphrase",
            salt,
            &params,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();

        assert!(mk1.is_locked());
        assert_eq!(mk1.len(), KEY_LEN);
        assert_eq!(mk1, mk2);
        assert_ne!(mk1, mk_other_pass);

        // Reject empty passphrase or short salt.
        assert!(matches!(
            derive_master_key(b"", salt, &params, MemoryLockPolicy::BestEffort),
            Err(CryptoError::KeyDerivationFailed(_))
        ));
        assert!(matches!(
            derive_master_key(
                b"valid-pass",
                b"short-salt",
                &params,
                MemoryLockPolicy::BestEffort
            ),
            Err(CryptoError::KeyDerivationFailed(_))
        ));

        // Deterministic device keypair derivation produces identical public keys for same context
        // and distinct keys across different device contexts.
        let kp_laptop_a = ClientKeyPair::derive_from_master_key(
            &mk1,
            b"dev_laptop_01",
            MemoryLockPolicy::Required,
        )
        .unwrap();
        let kp_laptop_b = ClientKeyPair::derive_from_master_key(
            &mk2,
            b"dev_laptop_01",
            MemoryLockPolicy::Required,
        )
        .unwrap();
        let kp_phone = ClientKeyPair::derive_from_master_key(
            &mk1,
            b"dev_phone_02",
            MemoryLockPolicy::Required,
        )
        .unwrap();

        assert!(kp_laptop_a.is_locked());
        assert_eq!(kp_laptop_a.public_key(), kp_laptop_b.public_key());
        assert_ne!(kp_laptop_a.public_key(), kp_phone.public_key());

        // Redacted debug output must never leak secret scalar bytes.
        let dbg = format!("{kp_laptop_a:?}");
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn wrap_and_unwrap_key_round_trips_both_algorithms_and_uses_randomized_ephemeral_keys() {
        for alg in [
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
        ] {
            let recipient = ClientKeyPair::generate(MemoryLockPolicy::Required).unwrap();
            let dek = generate_symmetric_key(MemoryLockPolicy::Required).unwrap();
            let aad = b"ws_alpha:res_doc_42:dev_01";

            let env1 = wrap_key_with_options(
                &dek,
                recipient.public_key(),
                WrapOptions {
                    algorithm: alg,
                    scope: EnvelopeScope::File,
                    key_version: 3,
                    aad,
                    lock_policy: None,
                },
            )
            .unwrap();
            let env2 = wrap_key_with_options(
                &dek,
                recipient.public_key(),
                WrapOptions {
                    algorithm: alg,
                    scope: EnvelopeScope::File,
                    key_version: 3,
                    aad,
                    lock_policy: Some(MemoryLockPolicy::Required),
                },
            )
            .unwrap();

            // Fresh ephemeral key and nonce on each wrap prevent ciphertext correlation.
            assert_ne!(env1.ephemeral_public_key, env2.ephemeral_public_key);
            assert_ne!(env1.wrapped_key_ciphertext, env2.wrapped_key_ciphertext);
            // Raw DEK must never appear inside the serialized server envelope.
            let serialized = serde_json::to_vec(&env1).unwrap();
            assert!(
                !serialized
                    .windows(KEY_LEN)
                    .any(|window| window == dek.as_slice())
            );

            // Convenience `unwrap_key` inherits `recipient.secret_key().policy()` (`Required`).
            let recovered = unwrap_key(&env1, recipient.secret_key(), aad).unwrap();
            assert_eq!(recovered.policy(), MemoryLockPolicy::Required);
            assert!(recovered.is_locked());
            assert_eq!(recovered, dek);
        }
    }

    #[test]
    fn unwrap_key_fails_on_wrong_private_key() {
        let intended_recipient = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let wrong_recipient = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let aad = b"resource:confidential-roadmap";

        let envelope = wrap_key(&dek, intended_recipient.public_key(), aad).unwrap();
        let err = unwrap_key(&envelope, wrong_recipient.secret_key(), aad).unwrap_err();
        assert_eq!(err, CryptoError::AuthenticationFailed);
    }

    #[test]
    fn unwrap_key_fails_on_corrupted_ciphertext_tag_nonce_ephemeral_key_or_header() {
        let recipient = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let aad = b"ws_01:res_09";

        let baseline = wrap_key(&dek, recipient.public_key(), aad).unwrap();

        // 1. Flip a bit in the encrypted key body.
        let mut bad_body = baseline.clone();
        bad_body.wrapped_key_ciphertext[0] ^= 0x01;
        assert_eq!(
            unwrap_key(&bad_body, recipient.secret_key(), aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // 2. Flip a bit in the trailing 16-byte authentication tag.
        let mut bad_tag = baseline.clone();
        let last = bad_tag.wrapped_key_ciphertext.len() - 1;
        bad_tag.wrapped_key_ciphertext[last] ^= 0x80;
        assert_eq!(
            unwrap_key(&bad_tag, recipient.secret_key(), aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // 3. Truncate ciphertext.
        let mut truncated = baseline.clone();
        truncated.wrapped_key_ciphertext.pop();
        assert_eq!(
            unwrap_key(&truncated, recipient.secret_key(), aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // 4. Flip a bit in the nonce.
        let mut bad_nonce = baseline.clone();
        bad_nonce.nonce[0] ^= 0x04;
        assert_eq!(
            unwrap_key(&bad_nonce, recipient.secret_key(), aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // 5. Substitute another valid ephemeral public key.
        let rogue_ephemeral = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let mut bad_ephemeral = baseline.clone();
        bad_ephemeral.ephemeral_public_key = rogue_ephemeral.public_key().as_bytes().to_vec();
        assert_eq!(
            unwrap_key(&bad_ephemeral, recipient.secret_key(), aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // 6. Rollback/tamper key_version or scope in header (caught by canonical header AAD!).
        let mut tampered_version = baseline.clone();
        tampered_version.key_version = 99;
        assert_eq!(
            unwrap_key(&tampered_version, recipient.secret_key(), aad),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut tampered_scope = baseline.clone();
        tampered_scope.scope = EnvelopeScope::Workspace;
        assert_eq!(
            unwrap_key(&tampered_scope, recipient.secret_key(), aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // 7. Unsupported envelope format version fails with UnsupportedFormat.
        let mut future_version = baseline;
        future_version.envelope_version = KEY_ENVELOPE_VERSION + 1;
        assert!(matches!(
            unwrap_key(&future_version, recipient.secret_key(), aad),
            Err(CryptoError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn unwrap_key_fails_on_aad_mismatch() {
        let recipient = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();

        let envelope = wrap_key(
            &dek,
            recipient.public_key(),
            b"workspace=eng;file=design.pdf",
        )
        .unwrap();

        assert_eq!(
            unwrap_key(
                &envelope,
                recipient.secret_key(),
                b"workspace=eng;file=payroll.xlsx"
            ),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            unwrap_key(&envelope, recipient.secret_key(), b""),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_low_order_non_contributory_x25519_public_key() {
        let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let all_zero_pubkey = X25519PublicKey::from_bytes([0u8; 32]);
        assert!(matches!(
            wrap_key(&dek, &all_zero_pubkey, b"aad"),
            Err(CryptoError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn workspace_and_file_key_envelopes_enforce_context_binding_and_hierarchy() {
        let member_device = ClientKeyPair::generate(MemoryLockPolicy::Required).unwrap();
        let workspace_key = generate_symmetric_key(MemoryLockPolicy::Required).unwrap();
        let file_dek = generate_symmetric_key(MemoryLockPolicy::Required).unwrap();

        // 1. Workspace-level asymmetric envelope round-trip and tamper rejection.
        let ws_env = WorkspaceKeyEnvelope::wrap(
            &workspace_key,
            "ws_finance_01",
            "dev_macbook_01",
            2,
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            member_device.public_key(),
        )
        .unwrap();

        let ws_json = serde_json::to_string(&ws_env).unwrap();
        let ws_decoded: WorkspaceKeyEnvelope = serde_json::from_str(&ws_json).unwrap();
        let unwrapped_ws_key = ws_decoded
            .unwrap(
                member_device.secret_key(),
                "ws_finance_01",
                "dev_macbook_01",
                MemoryLockPolicy::Required,
            )
            .unwrap();
        assert_eq!(unwrapped_ws_key, workspace_key);

        let mut swapped_ws = ws_decoded.clone();
        swapped_ws.workspace_id = "ws_hr_02".to_owned();
        assert_eq!(
            swapped_ws.unwrap(
                member_device.secret_key(),
                "ws_hr_02",
                "dev_macbook_01",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        // 2. Direct device-wrapped FileKeyEnvelope round-trip and metadata AAD tamper rejection.
        let file_env = FileKeyEnvelope::wrap(
            &file_dek,
            "ws_finance_01",
            "res_q4_board_deck",
            "dev_macbook_01",
            CipherSuite::ChaCha20Poly1305,
            1,
            KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
            member_device.public_key(),
        )
        .unwrap();

        let file_json = serde_json::to_string(&file_env).unwrap();
        let file_decoded: FileKeyEnvelope = serde_json::from_str(&file_json).unwrap();
        let unwrapped_dek = file_decoded
            .unwrap(
                member_device.secret_key(),
                "ws_finance_01",
                "res_q4_board_deck",
                "dev_macbook_01",
                MemoryLockPolicy::Required,
            )
            .unwrap();
        assert_eq!(unwrapped_dek, file_dek);

        // Tampering with resource_id or payload_cipher_suite invalidates AAD authentication.
        let mut wrong_res = file_decoded.clone();
        wrong_res.resource_id = "res_other_doc".to_owned();
        assert_eq!(
            wrong_res.unwrap(
                member_device.secret_key(),
                "ws_finance_01",
                "res_other_doc",
                "dev_macbook_01",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut downgraded_suite = file_decoded.clone();
        downgraded_suite.payload_cipher_suite = CipherSuite::Aes256Gcm;
        assert_eq!(
            downgraded_suite.unwrap(
                member_device.secret_key(),
                "ws_finance_01",
                "res_q4_board_deck",
                "dev_macbook_01",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        // Cross-scope substitution (placing a Workspace wrapped_key inside a FileKeyEnvelope) fails.
        let mut cross_scope = file_decoded;
        cross_scope.wrapped_key = ws_decoded.wrapped_key;
        assert!(matches!(
            cross_scope.unwrap(
                member_device.secret_key(),
                "ws_finance_01",
                "res_q4_board_deck",
                "dev_macbook_01",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }

    #[test]
    fn hierarchical_workspace_file_key_envelope_round_trips_and_rejects_wrong_key() {
        let workspace_key = generate_symmetric_key(MemoryLockPolicy::Required).unwrap();
        let file_dek = generate_symmetric_key(MemoryLockPolicy::Required).unwrap();

        let hier_env = WorkspaceFileKeyEnvelope::wrap(
            &file_dek,
            &workspace_key,
            "ws_finance_01",
            "res_q4_board_deck",
            CipherSuite::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305,
            2,
            1,
        )
        .unwrap();
        let recovered_hier_dek = hier_env
            .unwrap(
                &workspace_key,
                "ws_finance_01",
                "res_q4_board_deck",
                MemoryLockPolicy::Required,
            )
            .unwrap();
        assert_eq!(recovered_hier_dek, file_dek);

        let wrong_ws_key = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        assert_eq!(
            hier_env.unwrap(
                &wrong_ws_key,
                "ws_finance_01",
                "res_q4_board_deck",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_server_substituted_valid_envelopes_across_workspaces_resources_and_devices() {
        // Alice's keypair is registered, and Alice has legitimate envelopes in `ws_public` / `res_decoy`.
        // A malicious server returns those valid, untampered envelopes when Alice requests `ws_secret` / `res_target`.
        let alice_device = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let decoy_ws_key = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let decoy_dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();

        let valid_decoy_ws_env = WorkspaceKeyEnvelope::wrap(
            &decoy_ws_key,
            "ws_public",
            "dev_alice_01",
            1,
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            alice_device.public_key(),
        )
        .unwrap();

        // Cross-workspace and cross-device substitution rejected on WorkspaceKeyEnvelope::unwrap.
        assert!(matches!(
            valid_decoy_ws_env.unwrap(
                alice_device.secret_key(),
                "ws_secret",
                "dev_alice_01",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            valid_decoy_ws_env.unwrap(
                alice_device.secret_key(),
                "ws_public",
                "dev_alice_02",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let valid_decoy_file_env = FileKeyEnvelope::wrap(
            &decoy_dek,
            "ws_public",
            "res_decoy",
            "dev_alice_01",
            CipherSuite::Aes256Gcm,
            1,
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            alice_device.public_key(),
        )
        .unwrap();

        // Cross-workspace, cross-resource, and cross-device substitution rejected on FileKeyEnvelope::unwrap.
        assert!(matches!(
            valid_decoy_file_env.unwrap(
                alice_device.secret_key(),
                "ws_secret",
                "res_decoy",
                "dev_alice_01",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            valid_decoy_file_env.unwrap(
                alice_device.secret_key(),
                "ws_public",
                "res_target",
                "dev_alice_01",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            valid_decoy_file_env.unwrap(
                alice_device.secret_key(),
                "ws_public",
                "res_decoy",
                "dev_alice_02",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let valid_decoy_hier_env = WorkspaceFileKeyEnvelope::wrap(
            &decoy_dek,
            &decoy_ws_key,
            "ws_public",
            "res_decoy",
            CipherSuite::Aes256Gcm,
            CipherSuite::Aes256Gcm,
            1,
            1,
        )
        .unwrap();

        // Cross-workspace and cross-resource substitution rejected on WorkspaceFileKeyEnvelope::unwrap.
        assert!(matches!(
            valid_decoy_hier_env.unwrap(
                &decoy_ws_key,
                "ws_secret",
                "res_decoy",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            valid_decoy_hier_env.unwrap(
                &decoy_ws_key,
                "ws_public",
                "res_target",
                MemoryLockPolicy::BestEffort,
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn wrap_operations_preserve_required_memory_lock_policy_under_rlimit_zero_in_subprocess() {
        const CHILD_ENV: &str = "VEIL_TEST_ENVELOPE_LOCK_POLICY_CHILD";

        if std::env::var_os(CHILD_ENV).is_some() {
            // Allocate `Required` keys before lowering soft RLIMIT_MEMLOCK to 0.
            let recipient = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
            let required_dek = generate_symmetric_key(MemoryLockPolicy::Required).unwrap();
            let best_effort_dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
            let best_effort_ws_key = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();

            let lowered = crate::memory::lower_soft_rlimit_memlock_to_zero_for_test();

            if lowered
                && matches!(
                    SecretBuffer::zeroed(32, MemoryLockPolicy::Required),
                    Err(CryptoError::MemoryLockFailed(_))
                )
            {
                // 1. `wrap_key` on a `Required` DEK must fail closed instead of downgrading intermediates.
                assert!(matches!(
                    wrap_key(&required_dek, recipient.public_key(), b"aad"),
                    Err(CryptoError::MemoryLockFailed(_))
                ));

                // 2. `WrapOptions::with_lock_policy(Required)` upgrades a `BestEffort` DEK's intermediates.
                assert!(matches!(
                    wrap_key_with_options(
                        &best_effort_dek,
                        recipient.public_key(),
                        WrapOptions::new(b"aad").with_lock_policy(MemoryLockPolicy::Required),
                    ),
                    Err(CryptoError::MemoryLockFailed(_))
                ));

                // 3. `WorkspaceFileKeyEnvelope::wrap` propagates `Required` if either DEK or WKEK is `Required`.
                assert!(matches!(
                    WorkspaceFileKeyEnvelope::wrap(
                        &required_dek,
                        &best_effort_ws_key,
                        "ws_01",
                        "res_01",
                        CipherSuite::Aes256Gcm,
                        CipherSuite::Aes256Gcm,
                        1,
                        1,
                    ),
                    Err(CryptoError::MemoryLockFailed(_))
                ));

                // 4. Pure `BestEffort` keys continue to succeed under `RLIMIT_MEMLOCK=0`.
                let ok_env = wrap_key(&best_effort_dek, recipient.public_key(), b"aad").unwrap();
                let recovered = unwrap_key(&ok_env, recipient.secret_key(), b"aad").unwrap();
                assert_eq!(recovered, best_effort_dek);
            }
            return;
        }

        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .env(CHILD_ENV, "1")
            .arg("--exact")
            .arg("envelope::tests::wrap_operations_preserve_required_memory_lock_policy_under_rlimit_zero_in_subprocess")
            .arg("--nocapture")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "isolated envelope lock-policy subprocess test failed"
        );
    }

    #[test]
    fn purged_keys_cannot_wrap_or_unwrap_and_integrate_with_purge_registry() {
        let registry = PurgeRegistry::new();
        let client = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let pubkey = *client.public_key();
        let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let envelope = wrap_key(&dek, &pubkey, b"doc-aad").unwrap();

        let managed_client = registry.register_secret(client);
        let managed_dek = registry.register_secret(dek);

        registry.on_file_close();
        assert!(managed_client.is_purged());
        assert!(managed_dek.is_purged());

        managed_dek.with_lock(|purged_dek| {
            assert_eq!(
                wrap_key(purged_dek, &pubkey, b"doc-aad"),
                Err(CryptoError::SecretPurged)
            );
        });
        managed_client.with_lock(|purged_client| {
            assert_eq!(
                unwrap_key(&envelope, purged_client.secret_key(), b"doc-aad"),
                Err(CryptoError::SecretPurged)
            );
        });
    }

    #[test]
    fn workspace_wrapped_dek_unwrap_expected_and_detached_parts_round_trip() {
        let policy = MemoryLockPolicy::BestEffort;
        let wkek = generate_symmetric_key(policy).unwrap();
        let dek = generate_symmetric_key(policy).unwrap();

        for (wrap_suite, payload_suite) in [
            (CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm),
            (CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305),
            (CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm),
            (CipherSuite::ChaCha20Poly1305, CipherSuite::ChaCha20Poly1305),
        ] {
            let wrapped = WorkspaceWrappedDek::wrap(
                &dek,
                &wkek,
                "ws_team_alpha",
                "res_doc_42",
                wrap_suite,
                payload_suite,
                3,
                7,
            )
            .unwrap();

            assert_ne!(wrapped.canonical_aad().len(), 0);
            let (ct_body, tag) = wrapped.split_ciphertext_and_tag().unwrap();
            assert_eq!(ct_body.len(), KEY_LEN);
            let nonce: [u8; NONCE_LEN] = wrapped.nonce.as_slice().try_into().unwrap();

            let reconstructed = WorkspaceWrappedDek::from_detached_parts(
                "ws_team_alpha",
                "res_doc_42",
                wrap_suite,
                payload_suite,
                3,
                7,
                nonce,
                ct_body,
                *tag,
            )
            .unwrap();
            assert_eq!(reconstructed, wrapped);
            assert_eq!(reconstructed.canonical_aad(), wrapped.canonical_aad());

            let unwrapped = reconstructed
                .unwrap_expected(&wkek, "ws_team_alpha", "res_doc_42", 3, 7, policy)
                .unwrap();
            assert_eq!(unwrapped, dek);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_wrapped_dek_rejects_version_context_cipher_and_ciphertext_tampering() {
        let policy = MemoryLockPolicy::BestEffort;
        let wkek = generate_symmetric_key(policy).unwrap();
        let wrong_wkek = generate_symmetric_key(policy).unwrap();
        let dek = generate_symmetric_key(policy).unwrap();

        let wrapped = WorkspaceWrappedDek::wrap(
            &dek,
            &wkek,
            "ws_alpha",
            "res_doc_1",
            CipherSuite::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305,
            2,
            5,
        )
        .unwrap();

        // Wrong expected wk_version / dek_version / zero versions fail closed before AEAD.
        assert!(matches!(
            wrapped.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 1, 5, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            wrapped.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 4, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            wrapped.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 0, 5, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            wrapped.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 0, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Wrong workspace_id / resource_id.
        assert!(matches!(
            wrapped.unwrap_expected(&wkek, "ws_beta", "res_doc_1", 2, 5, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            wrapped.unwrap_expected(&wkek, "ws_alpha", "res_doc_2", 2, 5, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Wrong WKEK.
        assert_eq!(
            wrapped.unwrap_expected(&wrong_wkek, "ws_alpha", "res_doc_1", 2, 5, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        // Tampered metadata fields bound in AAD (even if caller passes matching expected values).
        let mut tampered_wk_ver = wrapped.clone();
        tampered_wk_ver.workspace_key_version = 3;
        assert_eq!(
            tampered_wk_ver.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 3, 5, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut tampered_dek_ver = wrapped.clone();
        tampered_dek_ver.file_key_version = 6;
        assert_eq!(
            tampered_dek_ver.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 6, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut swapped_wrap_suite = wrapped.clone();
        swapped_wrap_suite.wrap_cipher_suite = CipherSuite::ChaCha20Poly1305;
        assert_eq!(
            swapped_wrap_suite.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 5, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut swapped_payload_suite = wrapped.clone();
        swapped_payload_suite.payload_cipher_suite = CipherSuite::Aes256Gcm;
        assert_eq!(
            swapped_payload_suite.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 5, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        // Tampered ciphertext body, tag, and nonce.
        let mut tampered_ct = wrapped.clone();
        tampered_ct.wrapped_dek_ciphertext[0] ^= 0x80;
        assert_eq!(
            tampered_ct.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 5, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut tampered_tag = wrapped.clone();
        let last_idx = tampered_tag.wrapped_dek_ciphertext.len() - 1;
        tampered_tag.wrapped_dek_ciphertext[last_idx] ^= 0x01;
        assert_eq!(
            tampered_tag.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 5, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut tampered_nonce = wrapped.clone();
        tampered_nonce.nonce[0] ^= 0x40;
        assert_eq!(
            tampered_nonce.unwrap_expected(&wkek, "ws_alpha", "res_doc_1", 2, 5, policy),
            Err(CryptoError::AuthenticationFailed)
        );

        // Invalid detached ciphertext length.
        let nonce: [u8; NONCE_LEN] = wrapped.nonce.as_slice().try_into().unwrap();
        assert!(matches!(
            WorkspaceWrappedDek::from_detached_parts(
                "ws_alpha",
                "res_doc_1",
                CipherSuite::Aes256Gcm,
                CipherSuite::Aes256Gcm,
                2,
                5,
                nonce,
                &[0u8; 31],
                [0u8; TAG_LEN],
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wrapped_workspace_key_link_multi_hop_chain_and_tamper_rejection() {
        let policy = MemoryLockPolicy::BestEffort;
        let wk1 = generate_symmetric_key(policy).unwrap();
        let wk2 = generate_symmetric_key(policy).unwrap();
        let wk3 = generate_symmetric_key(policy).unwrap();
        let wk4 = generate_symmetric_key(policy).unwrap();

        let link_2_1 =
            WrappedWorkspaceKeyLink::wrap(&wk1, &wk2, "ws_chain", 1, 2, CipherSuite::Aes256Gcm)
                .unwrap();
        let link_3_2 = WrappedWorkspaceKeyLink::wrap(
            &wk2,
            &wk3,
            "ws_chain",
            2,
            3,
            CipherSuite::ChaCha20Poly1305,
        )
        .unwrap();
        let link_4_3 =
            WrappedWorkspaceKeyLink::wrap(&wk3, &wk4, "ws_chain", 3, 4, CipherSuite::Aes256Gcm)
                .unwrap();

        // Debug must redact ciphertext/nonce bytes while keeping structural metadata.
        let dbg_str = format!("{link_2_1:?}");
        assert!(dbg_str.contains("WrappedWorkspaceKeyLink"));
        assert!(dbg_str.contains("nonce_len"));
        assert!(dbg_str.contains("wrapped_wk_ciphertext_len"));
        assert!(!dbg_str.contains(&format!("{:?}", link_2_1.wrapped_wk_ciphertext)));

        let chain = vec![link_2_1.clone(), link_3_2.clone(), link_4_3.clone()];

        // Resolve every historical and current version from v4.
        assert_eq!(
            resolve_workspace_key_version(&wk4, 4, 4, "ws_chain", &chain, policy).unwrap(),
            wk4
        );
        assert_eq!(
            resolve_workspace_key_version(&wk4, 4, 3, "ws_chain", &chain, policy).unwrap(),
            wk3
        );
        assert_eq!(
            resolve_workspace_key_version(&wk4, 4, 2, "ws_chain", &chain, policy).unwrap(),
            wk2
        );
        assert_eq!(
            resolve_workspace_key_version(&wk4, 4, 1, "ws_chain", &chain, policy).unwrap(),
            wk1
        );

        // Skip link (v4 -> v1) also works directly.
        let skip_4_1 = WrappedWorkspaceKeyLink::wrap(
            &wk1,
            &wk4,
            "ws_chain",
            1,
            4,
            CipherSuite::ChaCha20Poly1305,
        )
        .unwrap();
        let mut chain_with_skip = chain.clone();
        chain_with_skip.push(skip_4_1);
        assert_eq!(
            resolve_workspace_key_version(&wk4, 4, 1, "ws_chain", &chain_with_skip, policy)
                .unwrap(),
            wk1
        );

        // Invalid versions, cycles, and missing links fail closed.
        assert!(matches!(
            WrappedWorkspaceKeyLink::wrap(&wk1, &wk2, "ws_chain", 0, 2, CipherSuite::Aes256Gcm),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            WrappedWorkspaceKeyLink::wrap(&wk2, &wk2, "ws_chain", 2, 2, CipherSuite::Aes256Gcm),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            WrappedWorkspaceKeyLink::wrap(&wk3, &wk2, "ws_chain", 3, 2, CipherSuite::Aes256Gcm),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            resolve_workspace_key_version(&wk4, 4, 5, "ws_chain", &chain, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            resolve_workspace_key_version(&wk4, 4, 0, "ws_chain", &chain, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            resolve_workspace_key_version(&wk4, 4, 1, "ws_other", &chain, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Corrupting a link into a cycle rejects resolution fail-closed.
        let mut cyclic_chain = chain.clone();
        cyclic_chain[0].parent_wk_version = cyclic_chain[0].wrapped_wk_version;
        assert!(matches!(
            resolve_workspace_key_version(&wk4, 4, 3, "ws_chain", &cyclic_chain, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Tamper tests on a single link: wrong workspace, wrong parent_wk_version, swapped cipher,
        // bit-flipped ciphertext/tag/nonce.
        assert!(matches!(
            link_2_1.unwrap(&wk2, "ws_wrong", 2, Some(1), policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            link_2_1.unwrap(&wk2, "ws_chain", 3, Some(1), policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            link_2_1.unwrap(&wk2, "ws_chain", 2, Some(2), policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert_eq!(
            link_2_1.unwrap(&wk3, "ws_chain", 2, Some(1), policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut swapped_cipher = link_2_1.clone();
        swapped_cipher.wrap_cipher_suite = CipherSuite::ChaCha20Poly1305;
        assert_eq!(
            swapped_cipher.unwrap(&wk2, "ws_chain", 2, Some(1), policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut flipped_ct = link_2_1.clone();
        flipped_ct.wrapped_wk_ciphertext[0] ^= 0x01;
        assert_eq!(
            flipped_ct.unwrap(&wk2, "ws_chain", 2, Some(1), policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut flipped_tag = link_2_1.clone();
        let last = flipped_tag.wrapped_wk_ciphertext.len() - 1;
        flipped_tag.wrapped_wk_ciphertext[last] ^= 0x80;
        assert_eq!(
            flipped_tag.unwrap(&wk2, "ws_chain", 2, Some(1), policy),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut flipped_nonce = link_2_1.clone();
        flipped_nonce.nonce[3] ^= 0x10;
        assert_eq!(
            flipped_nonce.unwrap(&wk2, "ws_chain", 2, Some(1), policy),
            Err(CryptoError::AuthenticationFailed)
        );

        // Zeroize scrubs all fields.
        let mut scrubbed = link_2_1;
        scrubbed.zeroize();
        assert_eq!(scrubbed.format_version, 0);
        assert_eq!(scrubbed.workspace_id, "");
        assert_eq!(scrubbed.parent_wk_version, 0);
        assert_eq!(scrubbed.wrapped_wk_version, 0);
        assert!(scrubbed.nonce.iter().all(|&b| b == 0));
        assert!(scrubbed.wrapped_wk_ciphertext.iter().all(|&b| b == 0));

        // Purged parent key fails closed.
        let registry = PurgeRegistry::new();
        let managed = registry.register_secret(wk4);
        registry.on_file_close();
        managed.with_lock(|purged| {
            assert_eq!(
                resolve_workspace_key_version(purged, 4, 1, "ws_chain", &chain, policy),
                Err(CryptoError::SecretPurged)
            );
        });
    }

    #[test]
    fn resolve_workspace_key_version_bfs_avoids_dead_end_greedy_branch() {
        let policy = MemoryLockPolicy::BestEffort;
        let wk1 = SecretBuffer::with_policy([0x11; KEY_LEN], policy).unwrap();
        let wk2 = SecretBuffer::with_policy([0x22; KEY_LEN], policy).unwrap();
        let wk3 = SecretBuffer::with_policy([0x33; KEY_LEN], policy).unwrap();
        let wk4 = SecretBuffer::with_policy([0x44; KEY_LEN], policy).unwrap();
        let wk5 = SecretBuffer::with_policy([0x55; KEY_LEN], policy).unwrap();
        let ws = "ws_bfs_trap";

        // Dead-end shortcut v5 -> v2 (v2 has no path to v1) alongside valid path v5 -> v4 -> v3 -> v1.
        let links = vec![
            WrappedWorkspaceKeyLink::wrap(&wk2, &wk5, ws, 2, 5, CipherSuite::Aes256Gcm).unwrap(),
            WrappedWorkspaceKeyLink::wrap(&wk4, &wk5, ws, 4, 5, CipherSuite::Aes256Gcm).unwrap(),
            WrappedWorkspaceKeyLink::wrap(&wk3, &wk4, ws, 3, 4, CipherSuite::ChaCha20Poly1305)
                .unwrap(),
            WrappedWorkspaceKeyLink::wrap(&wk1, &wk3, ws, 1, 3, CipherSuite::Aes256Gcm).unwrap(),
        ];

        let resolved = resolve_workspace_key_version(&wk5, 5, 1, ws, &links, policy).unwrap();
        assert_eq!(resolved.as_slice(), wk1.as_slice());
    }

    #[test]
    fn resolve_workspace_key_version_rejects_duplicate_links_fail_closed() {
        let policy = MemoryLockPolicy::BestEffort;
        let wk1 = SecretBuffer::with_policy([0xA1; KEY_LEN], policy).unwrap();
        let wk2 = SecretBuffer::with_policy([0xA2; KEY_LEN], policy).unwrap();
        let valid =
            WrappedWorkspaceKeyLink::wrap(&wk1, &wk2, "ws_dup", 1, 2, CipherSuite::Aes256Gcm)
                .unwrap();
        let mut tampered = valid.clone();
        tampered.wrapped_wk_ciphertext[0] ^= 0xFF;

        for (label, target, slice) in [
            ("valid+valid", 1, vec![valid.clone(), valid.clone()]),
            ("valid+tampered", 1, vec![valid.clone(), tampered.clone()]),
            ("tampered+valid", 1, vec![tampered, valid.clone()]),
            ("target==current", 2, vec![valid.clone(), valid]),
        ] {
            let err = resolve_workspace_key_version(&wk2, 2, target, "ws_dup", &slice, policy)
                .expect_err(label);
            assert!(
                matches!(err, CryptoError::EnvelopeValidationFailed(_)),
                "case `{label}` expected EnvelopeValidationFailed, got {err:?}"
            );
        }
    }

    #[test]
    fn workspace_file_key_envelope_debug_redacts_nonce_and_ciphertext() {
        let policy = MemoryLockPolicy::BestEffort;
        let wkek = SecretBuffer::with_policy([0x5A; KEY_LEN], policy).unwrap();
        let dek = SecretBuffer::with_policy([0xA5; KEY_LEN], policy).unwrap();
        let env = WorkspaceWrappedDek::wrap(
            &dek,
            &wkek,
            "ws_debug_redaction",
            "res_debug_redaction",
            CipherSuite::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305,
            3,
            2,
        )
        .unwrap();

        let rendered = format!("{env:?}");
        assert!(rendered.contains("WorkspaceFileKeyEnvelope"));
        assert!(rendered.contains("nonce_len: 12"));
        assert!(rendered.contains("wrapped_dek_ciphertext_len: 48"));
        assert!(!rendered.contains("wrapped_dek_ciphertext: ["));
        assert!(!rendered.contains("nonce: ["));
    }

    mod prop_wkek_hierarchy {
        use super::*;
        use proptest::prelude::*;

        fn arb_suite() -> impl Strategy<Value = CipherSuite> {
            prop_oneof![
                Just(CipherSuite::Aes256Gcm),
                Just(CipherSuite::ChaCha20Poly1305),
            ]
        }

        fn arb_id() -> impl Strategy<Value = String> {
            "[a-zA-Z0-9_-]{1,32}"
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(32))]

            #[test]
            fn workspace_wrapped_dek_round_trip_and_detached_parity(
                ws_id in arb_id(),
                res_id in arb_id(),
                wrap_suite in arb_suite(),
                payload_suite in arb_suite(),
                wk_ver in 1u32..1000,
                dek_ver in 1u32..1000,
                wk_bytes in any::<[u8; KEY_LEN]>(),
                dek_bytes in any::<[u8; KEY_LEN]>(),
            ) {
                let policy = MemoryLockPolicy::BestEffort;
                let wkek = SecretBuffer::with_policy(wk_bytes, policy).unwrap();
                let dek = SecretBuffer::with_policy(dek_bytes, policy).unwrap();

                let wrapped = WorkspaceWrappedDek::wrap(
                    &dek,
                    &wkek,
                    &ws_id,
                    &res_id,
                    wrap_suite,
                    payload_suite,
                    wk_ver,
                    dek_ver,
                )
                .unwrap();

                let (ct_body, tag) = wrapped.split_ciphertext_and_tag().unwrap();
                let nonce: [u8; NONCE_LEN] = wrapped.nonce.as_slice().try_into().unwrap();
                let rebuilt = WorkspaceWrappedDek::from_detached_parts(
                    &ws_id,
                    &res_id,
                    wrap_suite,
                    payload_suite,
                    wk_ver,
                    dek_ver,
                    nonce,
                    ct_body,
                    *tag,
                )
                .unwrap();

                let recovered = rebuilt
                    .unwrap_expected(&wkek, &ws_id, &res_id, wk_ver, dek_ver, policy)
                    .unwrap();
                prop_assert_eq!(recovered.as_slice(), &dek_bytes);
            }

            #[test]
            fn wrapped_workspace_key_link_round_trip(
                ws_id in arb_id(),
                wrap_suite in arb_suite(),
                wrapped_ver in 1u32..500,
                delta in 1u32..500,
                prior_bytes in any::<[u8; KEY_LEN]>(),
                parent_bytes in any::<[u8; KEY_LEN]>(),
            ) {
                let policy = MemoryLockPolicy::BestEffort;
                let parent_ver = wrapped_ver + delta;
                let prior_wk = SecretBuffer::with_policy(prior_bytes, policy).unwrap();
                let parent_wk = SecretBuffer::with_policy(parent_bytes, policy).unwrap();

                let link = WrappedWorkspaceKeyLink::wrap(
                    &prior_wk,
                    &parent_wk,
                    &ws_id,
                    wrapped_ver,
                    parent_ver,
                    wrap_suite,
                )
                .unwrap();

                let resolved = resolve_workspace_key_version(
                    &parent_wk,
                    parent_ver,
                    wrapped_ver,
                    &ws_id,
                    &[link],
                    policy,
                )
                .unwrap();
                prop_assert_eq!(resolved.as_slice(), &prior_bytes);
            }
        }
    }

    #[test]
    fn mlkem768_public_key_rejects_wrong_length_and_out_of_range_modulus_q() {
        let valid_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let valid_pk = valid_kp.public_key().ml_kem_768.clone();
        assert_eq!(valid_pk.as_bytes().len(), ML_KEM_768_PUBLIC_KEY_LEN);
        assert_eq!(ML_KEM_768_PUBLIC_KEY_LEN, 1184);
        assert_eq!(ML_KEM_768_CIPHERTEXT_LEN, 1088);
        assert_eq!(ML_KEM_768_SEED_LEN, 64);
        assert_eq!(ML_KEM_768_SHARED_SECRET_LEN, 32);

        // Wrong lengths fail closed.
        assert!(matches!(
            MlKem768PublicKey::try_from_slice(&valid_pk.as_bytes()[..1183]),
            Err(CryptoError::InvalidPublicKey(_))
        ));
        let mut oversized = valid_pk.as_bytes().to_vec();
        oversized.push(0x00);
        assert!(matches!(
            MlKem768PublicKey::try_from_slice(&oversized),
            Err(CryptoError::InvalidPublicKey(_))
        ));

        // Out-of-range 12-bit coefficients >= q = 3329 (FIPS 203 §7.2 encapsulation-key check).
        let bad_coeff_bytes = [0xFFu8; ML_KEM_768_PUBLIC_KEY_LEN];
        assert!(matches!(
            MlKem768PublicKey::try_from_bytes(bad_coeff_bytes),
            Err(CryptoError::InvalidPublicKey(_))
        ));
        assert!(matches!(
            MlKem768PublicKey::try_from_slice(&bad_coeff_bytes),
            Err(CryptoError::InvalidPublicKey(_))
        ));

        // JSON serde round-trip succeeds for valid key and rejects out-of-range mod-q key.
        let json_valid = serde_json::to_string(&valid_pk).unwrap();
        let parsed_valid: MlKem768PublicKey = serde_json::from_str(&json_valid).unwrap();
        assert_eq!(parsed_valid, valid_pk);

        let json_bad = serde_json::to_string(&bad_coeff_bytes.to_vec()).unwrap();
        assert!(serde_json::from_str::<MlKem768PublicKey>(&json_bad).is_err());
    }

    #[test]
    fn hybrid_client_keypair_derivation_redacted_debug_and_purge_registry() {
        let params = fast_test_kdf_params();
        let mk = derive_master_key(
            b"pq-hybrid-passphrase",
            b"veil-pq-hybrid-salt-01",
            &params,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();

        let kp1 = HybridClientKeyPair::derive_from_master_key(
            &mk,
            b"dev_pq_01",
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
        let kp2 = HybridClientKeyPair::derive_from_master_key(
            &mk,
            b"dev_pq_01",
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
        let kp_other = HybridClientKeyPair::derive_from_master_key(
            &mk,
            b"dev_pq_02",
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();

        assert_eq!(kp1.public_key(), kp2.public_key());
        assert_ne!(kp1.public_key(), kp_other.public_key());

        // Redacted Debug must never leak raw seed bytes.
        let seed_dbg = format!("{:?}", kp1.ml_kem_768_seed());
        let kp_dbg = format!("{kp1:?}");
        assert!(seed_dbg.contains("REDACTED"));
        assert!(kp_dbg.contains("REDACTED"));

        // PurgeRegistry purges both X25519 scalar and ML-KEM-768 seed fail-closed.
        let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let env = wrap_key_hybrid(&dek, kp1.public_key(), b"purge-aad").unwrap();

        let registry = PurgeRegistry::new();
        let handle = registry.register_secret(kp1);
        let report = registry.on_file_close();
        assert_eq!(report.purged_targets, 1);
        assert!(handle.is_purged());

        let err = handle.with_lock(|kp| unwrap_key_hybrid(&env, kp, b"purge-aad"));
        assert!(matches!(err, Err(CryptoError::SecretPurged)));
    }

    #[test]
    fn hybrid_file_and_workspace_envelopes_round_trip_for_both_ciphers() {
        let policy = MemoryLockPolicy::BestEffort;
        let recipient = HybridClientKeyPair::generate(policy).unwrap();
        let wkek = generate_symmetric_key(policy).unwrap();
        let dek = generate_symmetric_key(policy).unwrap();

        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let alg = KeyWrapAlgorithm::hybrid_for_cipher_suite(suite);
            assert!(alg.is_hybrid());
            assert_eq!(KeyWrapAlgorithm::from_id(alg.id()), Some(alg));

            let ws_env = WorkspaceKeyEnvelope::wrap_hybrid(
                &wkek,
                "ws_pq_01",
                "dev_pq_01",
                3,
                alg,
                recipient.public_key(),
            )
            .unwrap();
            assert_eq!(
                ws_env.wrapped_key.kem_ciphertext.as_ref().map(Vec::len),
                Some(ML_KEM_768_CIPHERTEXT_LEN)
            );
            let ws_json = serde_json::to_string(&ws_env).unwrap();
            assert!(ws_json.contains("\"kem_ciphertext\""));
            let ws_parsed: WorkspaceKeyEnvelope = serde_json::from_str(&ws_json).unwrap();
            let recovered_wkek = ws_parsed
                .unwrap_hybrid(&recipient, "ws_pq_01", "dev_pq_01", policy)
                .unwrap();
            assert_eq!(recovered_wkek, wkek);

            let file_env = FileKeyEnvelope::wrap_hybrid(
                &dek,
                "ws_pq_01",
                "res_pq_doc_01",
                "dev_pq_01",
                suite,
                2,
                alg,
                recipient.public_key(),
            )
            .unwrap();
            let file_json = serde_json::to_string(&file_env).unwrap();
            let file_parsed: FileKeyEnvelope = serde_json::from_str(&file_json).unwrap();
            let recovered_dek = file_parsed
                .unwrap_hybrid(&recipient, "ws_pq_01", "res_pq_doc_01", "dev_pq_01", policy)
                .unwrap();
            assert_eq!(recovered_dek, dek);
        }

        // Classical envelopes omit kem_ciphertext in JSON for 100% backward compatibility.
        let classical_env = wrap_key(&dek, &recipient.public_key().x25519, b"legacy-aad").unwrap();
        assert!(classical_env.kem_ciphertext.is_none());
        let classical_json = serde_json::to_string(&classical_env).unwrap();
        assert!(!classical_json.contains("kem_ciphertext"));
        // Hybrid keypair can also unwrap legacy classical envelopes via x25519_secret_key().
        let recovered_legacy =
            unwrap_key(&classical_env, recipient.x25519_secret_key(), b"legacy-aad").unwrap();
        assert_eq!(recovered_legacy, dek);
    }

    #[test]
    fn hybrid_envelopes_reject_one_bit_tamper_across_every_field_and_wrong_key() {
        let policy = MemoryLockPolicy::BestEffort;
        let recipient = HybridClientKeyPair::generate(policy).unwrap();
        let attacker = HybridClientKeyPair::generate(policy).unwrap();
        let dek = generate_symmetric_key(policy).unwrap();

        for alg in [
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
        ] {
            let env = FileKeyEnvelope::wrap_hybrid(
                &dek,
                "ws_tamper",
                "res_tamper",
                "dev_tamper",
                CipherSuite::Aes256Gcm,
                1,
                alg,
                recipient.public_key(),
            )
            .unwrap();

            // 1. Flip 1 bit in ML-KEM-768 kem_ciphertext (ML-KEM implicit rejection -> AEAD tag fail).
            let mut bad_kem_ct = env.clone();
            bad_kem_ct.wrapped_key.kem_ciphertext.as_mut().unwrap()[500] ^= 0x01;
            assert_eq!(
                bad_kem_ct.unwrap_hybrid(
                    &recipient,
                    "ws_tamper",
                    "res_tamper",
                    "dev_tamper",
                    policy
                ),
                Err(CryptoError::AuthenticationFailed)
            );

            // 2. Flip 1 bit in X25519 ephemeral_public_key.
            let mut bad_eph = env.clone();
            bad_eph.wrapped_key.ephemeral_public_key[0] ^= 0x01;
            assert_eq!(
                bad_eph.unwrap_hybrid(&recipient, "ws_tamper", "res_tamper", "dev_tamper", policy),
                Err(CryptoError::AuthenticationFailed)
            );

            // 3. Flip 1 bit in wrapped_key_ciphertext payload byte.
            let mut bad_ct = env.clone();
            bad_ct.wrapped_key.wrapped_key_ciphertext[0] ^= 0x01;
            assert_eq!(
                bad_ct.unwrap_hybrid(&recipient, "ws_tamper", "res_tamper", "dev_tamper", policy),
                Err(CryptoError::AuthenticationFailed)
            );

            // 4. Flip 1 bit in trailing 16-byte AEAD integrity tag.
            let mut bad_tag = env.clone();
            let last_idx = bad_tag.wrapped_key.wrapped_key_ciphertext.len() - 1;
            bad_tag.wrapped_key.wrapped_key_ciphertext[last_idx] ^= 0x01;
            assert_eq!(
                bad_tag.unwrap_hybrid(&recipient, "ws_tamper", "res_tamper", "dev_tamper", policy),
                Err(CryptoError::AuthenticationFailed)
            );

            // 5. Flip 1 bit in nonce.
            let mut bad_nonce = env.clone();
            bad_nonce.wrapped_key.nonce[0] ^= 0x01;
            assert_eq!(
                bad_nonce.unwrap_hybrid(
                    &recipient,
                    "ws_tamper",
                    "res_tamper",
                    "dev_tamper",
                    policy
                ),
                Err(CryptoError::AuthenticationFailed)
            );

            // 6. Tamper caller AAD context (raw unwrap_key_hybrid with altered AAD).
            let raw_env = wrap_key_hybrid_with_options(
                &dek,
                recipient.public_key(),
                WrapOptions {
                    algorithm: alg,
                    scope: EnvelopeScope::File,
                    key_version: 1,
                    aad: b"aad-context-a",
                    lock_policy: Some(policy),
                },
            )
            .unwrap();
            assert_eq!(
                unwrap_key_hybrid(&raw_env, &recipient, b"aad-context-b"),
                Err(CryptoError::AuthenticationFailed)
            );

            // 7. Wrong recipient HybridClientKeyPair fails closed.
            assert_eq!(
                env.unwrap_hybrid(&attacker, "ws_tamper", "res_tamper", "dev_tamper", policy),
                Err(CryptoError::AuthenticationFailed)
            );

            // 8. Cross-scope substitution (File -> Workspace) fails closed.
            let ws_forged = WorkspaceKeyEnvelope {
                format_version: env.format_version,
                workspace_id: env.workspace_id.clone(),
                recipient_device_id: env.recipient_device_id.clone(),
                workspace_key_version: env.file_key_version,
                wrapped_key: env.wrapped_key.clone(),
            };
            assert!(matches!(
                ws_forged.unwrap_hybrid(&recipient, "ws_tamper", "dev_tamper", policy),
                Err(CryptoError::EnvelopeValidationFailed(_))
            ));
        }
    }

    #[test]
    fn classical_and_hybrid_apis_fail_closed_on_algorithm_mismatch() {
        let policy = MemoryLockPolicy::BestEffort;
        let recipient = HybridClientKeyPair::generate(policy).unwrap();
        let dek = generate_symmetric_key(policy).unwrap();

        // Classical wrap_key_with_options rejects hybrid algorithms.
        assert!(matches!(
            wrap_key_with_options(
                &dek,
                &recipient.public_key().x25519,
                WrapOptions::new_hybrid(b"aad")
            ),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Hybrid wrap_key_hybrid_with_options rejects classical algorithms.
        assert!(matches!(
            wrap_key_hybrid_with_options(&dek, recipient.public_key(), WrapOptions::new(b"aad")),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Classical unwrap_key rejects hybrid envelope.
        let hybrid_env = wrap_key_hybrid(&dek, recipient.public_key(), b"aad").unwrap();
        assert!(matches!(
            unwrap_key(&hybrid_env, recipient.x25519_secret_key(), b"aad"),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Classical unwrap_key rejects classical algorithm with unexpected kem_ciphertext.
        let mut smuggled = wrap_key(&dek, &recipient.public_key().x25519, b"aad").unwrap();
        smuggled.kem_ciphertext = Some(vec![0u8; ML_KEM_768_CIPHERTEXT_LEN]);
        assert!(matches!(
            unwrap_key(&smuggled, recipient.x25519_secret_key(), b"aad"),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Hybrid unwrap_key_hybrid rejects classical envelope and missing/truncated kem_ciphertext.
        let classical_env = wrap_key(&dek, &recipient.public_key().x25519, b"aad").unwrap();
        assert!(matches!(
            unwrap_key_hybrid(&classical_env, &recipient, b"aad"),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let mut missing_ct = hybrid_env.clone();
        missing_ct.kem_ciphertext = None;
        assert!(matches!(
            unwrap_key_hybrid(&missing_ct, &recipient, b"aad"),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let mut short_ct = hybrid_env;
        short_ct.kem_ciphertext = Some(vec![0u8; ML_KEM_768_CIPHERTEXT_LEN - 1]);
        assert!(matches!(
            unwrap_key_hybrid(&short_ct, &recipient, b"aad"),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }

    #[test]
    fn hybrid_unwrap_expected_enforces_version_pinning_fail_closed() {
        let policy = MemoryLockPolicy::BestEffort;
        let recipient = HybridClientKeyPair::generate(policy).unwrap();
        let wkek = generate_symmetric_key(policy).unwrap();
        let dek = generate_symmetric_key(policy).unwrap();

        let ws_env = WorkspaceKeyEnvelope::wrap_hybrid(
            &wkek,
            "ws_pin",
            "dev_pin",
            3,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            recipient.public_key(),
        )
        .unwrap();
        let recovered_wk = ws_env
            .unwrap_hybrid_expected(&recipient, "ws_pin", "dev_pin", 3, policy)
            .unwrap();
        assert_eq!(recovered_wk, wkek);
        assert!(matches!(
            ws_env.unwrap_hybrid_expected(&recipient, "ws_pin", "dev_pin", 2, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            ws_env.unwrap_hybrid_expected(&recipient, "ws_pin", "dev_pin", 0, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let file_env = FileKeyEnvelope::wrap_hybrid(
            &dek,
            "ws_pin",
            "res_pin",
            "dev_pin",
            CipherSuite::ChaCha20Poly1305,
            5,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
            recipient.public_key(),
        )
        .unwrap();
        let recovered_dek = file_env
            .unwrap_hybrid_expected(&recipient, "ws_pin", "res_pin", "dev_pin", 5, policy)
            .unwrap();
        assert_eq!(recovered_dek, dek);
        assert!(matches!(
            file_env.unwrap_hybrid_expected(&recipient, "ws_pin", "res_pin", "dev_pin", 4, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
        assert!(matches!(
            file_env.unwrap_hybrid_expected(&recipient, "ws_pin", "res_pin", "dev_pin", 0, policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }

    #[test]
    fn hybrid_hkdf_combiner_binds_envelope_version_and_scope() {
        let policy = MemoryLockPolicy::BestEffort;
        let ikm = SecretBuffer::with_policy([0xABu8; 64], policy).unwrap();
        let ct_sha = [0x11u8; 32];
        let pk_sha = [0x22u8; 32];
        let eph = X25519PublicKey::from_bytes([0x33u8; 32]);
        let rec = X25519PublicKey::from_bytes([0x44u8; 32]);

        let k_ws_v1 = derive_hybrid_kem_wrapping_key(
            &ikm,
            1,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            EnvelopeScope::Workspace,
            &ct_sha,
            &pk_sha,
            &eph,
            &rec,
            policy,
        )
        .unwrap();
        let k_file_v1 = derive_hybrid_kem_wrapping_key(
            &ikm,
            1,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            EnvelopeScope::File,
            &ct_sha,
            &pk_sha,
            &eph,
            &rec,
            policy,
        )
        .unwrap();
        let k_ws_v2 = derive_hybrid_kem_wrapping_key(
            &ikm,
            2,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            EnvelopeScope::Workspace,
            &ct_sha,
            &pk_sha,
            &eph,
            &rec,
            policy,
        )
        .unwrap();

        assert_ne!(k_ws_v1, k_file_v1);
        assert_ne!(k_ws_v1, k_ws_v2);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn packed_v3_buffer_round_trips_classical_hybrid_and_signing_on_single_page() {
        let policy = MemoryLockPolicy::BestEffort;
        let single_page = SecretBuffer::zeroed(1, policy).unwrap().allocated_bytes();

        let mut packed = SecretBuffer::zeroed(PACKED_V3_KEYSTORE_PLAINTEXT_LEN, policy).unwrap();
        OsRng.fill_bytes(packed.as_mut_slice());
        assert_eq!(packed.len(), 128);
        assert_eq!(
            packed.allocated_bytes(),
            single_page,
            "128B packed v3 SecretBuffer must fit inside 1 OS page"
        );

        let hybrid_pk = derive_hybrid_public_key_from_packed_v3(&packed).unwrap();
        let signing_vk = crate::signing::ed25519_verifying_key_from_packed_v3(&packed).unwrap();

        let wkek = generate_symmetric_key(policy).unwrap();
        let dek = generate_symmetric_key(policy).unwrap();

        let classical_ws = WorkspaceKeyEnvelope::wrap(
            &wkek,
            "ws_v3_test",
            "dev_v3_test",
            1,
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            &hybrid_pk.x25519,
        )
        .unwrap();
        let unwrapped_classical_ws = classical_ws
            .unwrap_from_packed_v3(&packed, "ws_v3_test", "dev_v3_test", policy)
            .unwrap();
        assert_eq!(unwrapped_classical_ws, wkek);

        let hybrid_ws = WorkspaceKeyEnvelope::wrap_hybrid(
            &wkek,
            "ws_v3_test",
            "dev_v3_test",
            2,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            &hybrid_pk,
        )
        .unwrap();
        let unwrapped_hybrid_ws = hybrid_ws
            .unwrap_hybrid_expected_from_packed_v3(&packed, "ws_v3_test", "dev_v3_test", 2, policy)
            .unwrap();
        assert_eq!(unwrapped_hybrid_ws, wkek);

        let classical_file = FileKeyEnvelope::wrap(
            &dek,
            "ws_v3_test",
            "res_v3_file",
            "dev_v3_test",
            CipherSuite::Aes256Gcm,
            1,
            KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
            &hybrid_pk.x25519,
        )
        .unwrap();
        let unwrapped_classical_file = classical_file
            .unwrap_from_packed_v3(&packed, "ws_v3_test", "res_v3_file", "dev_v3_test", policy)
            .unwrap();
        assert_eq!(unwrapped_classical_file, dek);

        let hybrid_file = FileKeyEnvelope::wrap_hybrid(
            &dek,
            "ws_v3_test",
            "res_v3_file",
            "dev_v3_test",
            CipherSuite::ChaCha20Poly1305,
            3,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
            &hybrid_pk,
        )
        .unwrap();
        let unwrapped_hybrid_file = hybrid_file
            .unwrap_hybrid_expected_from_packed_v3(
                &packed,
                "ws_v3_test",
                "res_v3_file",
                "dev_v3_test",
                3,
                policy,
            )
            .unwrap();
        assert_eq!(unwrapped_hybrid_file, dek);

        let sig = crate::signing::ed25519_sign_with_packed_v3(&packed, b"veil-v3-dpop").unwrap();
        assert!(signing_vk.verify_strict(b"veil-v3-dpop", &sig).is_ok());

        // Wrong-length buffer must fail closed.
        let wrong_len = SecretBuffer::zeroed(96, policy).unwrap();
        assert!(matches!(
            derive_hybrid_public_key_from_packed_v3(&wrong_len),
            Err(CryptoError::InvalidKeyLength {
                expected: 128,
                actual: 96
            })
        ));

        // Purged packed buffer must fail closed for every operation.
        packed.purge();
        assert_eq!(
            derive_hybrid_public_key_from_packed_v3(&packed),
            Err(CryptoError::SecretPurged)
        );
        assert_eq!(
            hybrid_file.unwrap_hybrid_from_packed_v3(
                &packed,
                "ws_v3_test",
                "res_v3_file",
                "dev_v3_test",
                policy,
            ),
            Err(CryptoError::SecretPurged)
        );
        assert_eq!(
            crate::signing::ed25519_sign_with_packed_v3(&packed, b"after-purge"),
            Err(CryptoError::SecretPurged)
        );
    }

    #[test]
    fn envelope_scope_identity_root_roundtrip_and_cross_scope_isolation() {
        assert_eq!(EnvelopeScope::IdentityRoot.id(), 3);
        assert_eq!(EnvelopeScope::from_id(3), Some(EnvelopeScope::IdentityRoot));
        assert_eq!(EnvelopeScope::from_id(4), None);
        assert_eq!(EnvelopeScope::IdentityRoot.as_str(), "identity_root");
        assert_eq!(EnvelopeScope::IdentityRoot.to_string(), "identity_root");

        let policy = MemoryLockPolicy::BestEffort;
        let recipient = HybridClientKeyPair::generate(policy).unwrap();
        let rsk = crate::signing::Ed25519SigningKey::generate(policy).unwrap();
        let aad = b"veil:rsk-transfer:usr_alice:dev_admin_2";

        let opts = WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::IdentityRoot,
            key_version: 1,
            aad,
            lock_policy: Some(policy),
        };
        let wrapped =
            wrap_key_hybrid_with_options(rsk.seed_buffer(), recipient.public_key(), opts).unwrap();
        assert_eq!(wrapped.scope, EnvelopeScope::IdentityRoot);

        let recovered_seed =
            unwrap_key_hybrid_with_policy(&wrapped, &recipient, aad, policy).unwrap();
        let recovered_rsk =
            crate::signing::Ed25519SigningKey::from_secret_buffer(recovered_seed).unwrap();
        assert_eq!(
            recovered_rsk.verifying_key().unwrap(),
            rsk.verifying_key().unwrap()
        );

        // Mutating scope to Workspace or File MUST fail AEAD authentication.
        for forged_scope in [EnvelopeScope::Workspace, EnvelopeScope::File] {
            let mut tampered = wrapped.clone();
            tampered.scope = forged_scope;
            assert_eq!(
                unwrap_key_hybrid_with_policy(&tampered, &recipient, aad, policy),
                Err(CryptoError::AuthenticationFailed)
            );
        }

        // Passing IdentityRoot envelope into WorkspaceKeyEnvelope or FileKeyEnvelope MUST fail closed.
        let fake_ws_env = WorkspaceKeyEnvelope {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id: "ws_1".to_owned(),
            recipient_device_id: "dev_1".to_owned(),
            workspace_key_version: 1,
            wrapped_key: wrapped.clone(),
        };
        assert!(matches!(
            fake_ws_env.unwrap_hybrid(&recipient, "ws_1", "dev_1", policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let fake_file_env = FileKeyEnvelope {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id: "ws_1".to_owned(),
            resource_id: "res_1".to_owned(),
            recipient_device_id: "dev_1".to_owned(),
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            file_key_version: 1,
            wrapped_key: wrapped,
        };
        assert!(matches!(
            fake_file_env.unwrap_hybrid(&recipient, "ws_1", "res_1", "dev_1", policy),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }
}
