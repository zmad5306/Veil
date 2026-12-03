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

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aead::{CipherSuite, ENVELOPE_FORMAT_VERSION, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::error::CryptoError;
use crate::memory::{MemoryLockPolicy, Purgeable, SecretBuffer};

/// Current wire/schema version for key-wrapping envelopes.
pub const KEY_ENVELOPE_VERSION: u16 = ENVELOPE_FORMAT_VERSION;

/// Length in bytes of an X25519 public key.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an X25519 secret scalar.
pub const X25519_SECRET_KEY_LEN: usize = 32;

/// Minimum salt length in bytes (128 bits) required for Argon2id master key derivation.
pub const MIN_KDF_SALT_LEN: usize = 16;

/// Maximum HKDF-SHA256 output length in bytes (`255 * 32 = 8160`).
pub const MAX_HKDF_OUTPUT_LEN: usize = 255 * 32;

const CLIENT_KEYPAIR_HKDF_SALT: &[u8] = b"veil-v1-client-x25519-salt";
const CLIENT_KEYPAIR_HKDF_LABEL: &[u8] = b"veil-v1-client-x25519-keypair";
const KEM_HKDF_SALT: &[u8] = b"veil-v1-x25519-kem-salt";
const KEM_HKDF_LABEL: &[u8] = b"veil-v1-x25519-kem-wrap";
const ENVELOPE_AAD_DOMAIN: &[u8] = b"veil-v1-wrapped-key-envelope-aad";
const WORKSPACE_AAD_DOMAIN: &[u8] = b"veil-v1-workspace-key-envelope";
const FILE_AAD_DOMAIN: &[u8] = b"veil-v1-file-key-envelope";
const WORKSPACE_FILE_WRAP_DOMAIN: &[u8] = b"veil-v1-workspace-wrapped-file-key";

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

/// Derives a domain-separated subkey of `output_len` bytes from `input_key_material`
/// using HKDF-SHA256 directly into a swap-pinned [`SecretBuffer`].
pub fn derive_subkey(
    input_key_material: &SecretBuffer,
    salt: Option<&[u8]>,
    info: &[u8],
    output_len: usize,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
    let ikm_slice = input_key_material.try_as_slice()?;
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

    let hkdf = Hkdf::<Sha256>::new(salt, ikm_slice);
    let mut derived = SecretBuffer::zeroed(output_len, policy)?;
    hkdf.expand(info, derived.as_mut_slice()).map_err(|_| {
        CryptoError::KeyDerivationFailed("HKDF-SHA256 expand rejected output length".to_owned())
    })?;
    Ok(derived)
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
        let mut raw = *self.scalar.try_as_array::<X25519_SECRET_KEY_LEN>()?;
        let secret = StaticSecret::from(raw);
        raw.zeroize();
        let pubkey = DalekPublicKey::from(&secret);
        Ok(X25519PublicKey::from_bytes(pubkey.to_bytes()))
    }

    /// Performs contributory X25519 Diffie-Hellman key agreement, storing the 32-byte
    /// shared secret inside a swap-pinned [`SecretBuffer`] and rejecting low-order points.
    fn diffie_hellman(
        &self,
        peer_public: &X25519PublicKey,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, CryptoError> {
        let mut raw = *self.scalar.try_as_array::<X25519_SECRET_KEY_LEN>()?;
        let secret = StaticSecret::from(raw);
        raw.zeroize();

        let peer = DalekPublicKey::from(*peer_public.as_bytes());
        let shared = secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidPublicKey(
                "peer X25519 public key produced a non-contributory shared secret".to_owned(),
            ));
        }

        SecretBuffer::with_policy(shared.as_bytes(), policy)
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

/// Supported asymmetric key-wrapping algorithms for recipient device envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum KeyWrapAlgorithm {
    /// X25519 ephemeral-static ECDH with HKDF-SHA256 and AES-256-GCM key wrapping.
    #[default]
    X25519HkdfSha256Aes256Gcm = 1,
    /// X25519 ephemeral-static ECDH with HKDF-SHA256 and ChaCha20-Poly1305 key wrapping.
    X25519HkdfSha256ChaCha20Poly1305 = 2,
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
            _ => None,
        }
    }

    /// Returns the canonical algorithm identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519HkdfSha256Aes256Gcm => "x25519-hkdf-sha256-aes-256-gcm",
            Self::X25519HkdfSha256ChaCha20Poly1305 => "x25519-hkdf-sha256-chacha20-poly1305",
        }
    }
}

impl fmt::Display for KeyWrapAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Domain scope bound into the authenticated key envelope header so workspace-level
/// envelopes and file-level envelopes cannot be substituted for one another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum EnvelopeScope {
    /// Wraps a shared workspace key-encryption key (WKEK).
    Workspace = 1,
    /// Wraps a per-document / per-file data-encryption key (DEK).
    #[default]
    File = 2,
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
            _ => None,
        }
    }

    /// Returns the canonical scope label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::File => "file",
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
    /// Target key hierarchy scope (`Workspace` or `File`).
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
    /// Creates default file-scoped wrapping options with `key_version = 1` and `aad`,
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

    /// Sets an explicit minimum [`MemoryLockPolicy`] for ephemeral/intermediate wrap buffers.
    #[must_use]
    pub const fn with_lock_policy(mut self, policy: MemoryLockPolicy) -> Self {
        self.lock_policy = Some(policy);
        self
    }
}

/// Opaque wrapped symmetric key envelope safe for storage on the Orchestration Server.
///
/// Contains strictly public ephemeral key material, algorithm/version identifiers,
/// nonce, and AEAD-authenticated wrapped key ciphertext — never raw symmetric keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKeyEnvelope {
    /// Wire schema version (`KEY_ENVELOPE_VERSION`).
    pub envelope_version: u16,
    /// Key-wrapping algorithm used to seal the symmetric key.
    pub algorithm: KeyWrapAlgorithm,
    /// Key hierarchy scope (`Workspace` or `File`), cryptographically bound via AAD.
    pub scope: EnvelopeScope,
    /// Monotonic key version (`>= 1`) for rollback detection and key rotation.
    pub key_version: u32,
    /// One-time 32-byte X25519 ephemeral public key paired with the recipient public key.
    pub ephemeral_public_key: Vec<u8>,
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
/// [`WrapOptions`] (algorithm, scope, key version, AAD, and memory-lock policy).
pub fn wrap_key_with_options(
    key_to_wrap: &SecretBuffer,
    recipient_pubkey: &X25519PublicKey,
    options: WrapOptions<'_>,
) -> Result<WrappedKeyEnvelope, CryptoError> {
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

    let wrapping_key = derive_kem_wrapping_key(
        &shared_secret,
        KEY_ENVELOPE_VERSION,
        options.algorithm,
        options.scope,
        &ephemeral_public,
        recipient_pubkey,
        effective_policy,
    )?;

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
        nonce: nonce.to_vec(),
        wrapped_key_ciphertext,
    })
}

/// Unwraps `envelope` using `client_privkey` and verifies `aad`, returning the
/// recovered 256-bit key in a swap-pinned [`SecretBuffer`] inheriting `client_privkey.policy()`.
pub fn unwrap_key(
    envelope: &WrappedKeyEnvelope,
    client_privkey: &X25519SecretKey,
    aad: &[u8],
) -> Result<SecretBuffer, CryptoError> {
    unwrap_key_with_policy(envelope, client_privkey, aad, client_privkey.policy())
}

/// Unwraps `envelope` using `client_privkey` and verifies `aad`, writing the recovered
/// symmetric key directly into a [`SecretBuffer`] governed by `policy`.
pub fn unwrap_key_with_policy(
    envelope: &WrappedKeyEnvelope,
    client_privkey: &X25519SecretKey,
    aad: &[u8],
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, CryptoError> {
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

    let intermediate_policy = policy.strictest(client_privkey.policy());
    let ephemeral_public = X25519PublicKey::try_from_slice(&envelope.ephemeral_public_key)?;
    let recipient_public = client_privkey.public_key()?;
    let shared_secret = client_privkey.diffie_hellman(&ephemeral_public, intermediate_policy)?;

    let wrapping_key = derive_kem_wrapping_key(
        &shared_secret,
        envelope.envelope_version,
        envelope.algorithm,
        envelope.scope,
        &ephemeral_public,
        &recipient_public,
        intermediate_policy,
    )?;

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
/// directly for a recipient device's X25519 public key.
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
}

/// Hierarchical file key envelope sealing a per-file DEK under a symmetric Workspace Key (WKEK)
/// so workspace members who already unwrapped a [`WorkspaceKeyEnvelope`] can derive/open
/// document DEKs without O(devices * files) asymmetric envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn append_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len_u64 = bytes.len() as u64;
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
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm => {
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
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305 => {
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
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm => {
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
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305 => {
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
}
