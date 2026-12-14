//! Binary-agnostic streaming AEAD encryption, chunked framing, and key/nonce rotation.
//!
//! Implements Story #4 (HLR §4, §6):
//! - Hardware-accelerated AES-256-GCM (AES-NI / `ARMv8` Crypto Extensions via runtime CPU
//!   detection in `aes-gcm`) and constant-time `ChaCha20-Poly1305`.
//! - Binary-agnostic `application/octet-stream` framing operating strictly on raw byte streams
//!   with zero inspection of filenames, extensions, or payload schemas.
//! - Unique 96-bit CSPRNG stream nonces (`OsRng`), HKDF-SHA256 per-stream subkeys, monotonic
//!   per-chunk nonces, and domain-separated AAD binding of header, sequence number, finality
//!   flag, chunk length, and caller context.
//! - Swap-pinned, page-isolated [`SecretBuffer`] (backed by [`crate::memory::LockedBuffer`])
//!   containers for symmetric keys, derived subkeys, chunk buffers, and decrypted plaintext so
//!   all secret material shares one unified pinned/zeroized/[`Purgeable`] lifecycle.

use core::fmt;
use std::io::{self, Cursor, Read, Write};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce, Tag as AesTag};
use chacha20poly1305::{
    ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce, Tag as ChaChaTag,
};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;
use crate::memory::{MemoryLockPolicy, Purgeable, SecretBuffer};

/// Current binary envelope format version for encrypted Veil payloads.
pub const ENVELOPE_FORMAT_VERSION: u16 = 1;

/// Symmetric key length in bytes (256-bit keys for AES-256-GCM and `ChaCha20-Poly1305`).
pub const KEY_LEN: usize = 32;

/// AEAD nonce length in bytes (96-bit nonces).
pub const NONCE_LEN: usize = 12;

/// AEAD authentication tag length in bytes (128-bit tags).
pub const TAG_LEN: usize = 16;

/// Canonical MIME content type for all encrypted Veil blobs (HLR §6).
pub const PAYLOAD_CONTENT_TYPE: &str = "application/octet-stream";

/// 4-byte wire magic prefix identifying an encrypted Veil AEAD stream.
pub const STREAM_MAGIC: [u8; 4] = *b"VEIL";

/// Fixed byte length of a serialized [`StreamHeader`].
pub const HEADER_LEN: usize = 4 + 2 + 1 + 4 + NONCE_LEN;

/// Minimum configurable plaintext chunk size in bytes (16 bytes).
pub const MIN_CHUNK_SIZE: usize = 16;

/// Default plaintext chunk size in bytes (64 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum configurable plaintext chunk size in bytes (16 MiB).
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;

/// Wire prefix length per chunk (`1` flag byte + `4` big-endian length bytes).
const CHUNK_PREFIX_LEN: usize = 5;

const CHUNK_FLAG_MORE: u8 = 0x00;
const CHUNK_FLAG_FINAL: u8 = 0x01;

const STREAM_SUBKEY_DOMAIN: &[u8] = b"veil-aead-stream-subkey-v1";
const CHUNK_AAD_DOMAIN: &[u8] = b"veil-aead-chunk-aad-v1";

/// Bulk payload and streaming chunk buffers use [`MemoryLockPolicy::NoLock`] so they retain
/// page-isolated allocation, core-dump exclusion (`MADV_DONTDUMP`), [`ZeroizeOnDrop`], and
/// [`Purgeable`] lifecycle hooks without starving tight OS `mlock` (often 64 KiB on
/// unprivileged Linux) or Windows `VirtualLock` (~160–200 KiB) quotas reserved for
/// 32-byte cryptographic keys.
pub(crate) const BULK_PAYLOAD_LOCK_POLICY: MemoryLockPolicy = MemoryLockPolicy::NoLock;

/// Self-scrubbing, page-isolated, core-dump-excluded plaintext byte buffer backed by
/// [`SecretBuffer`] (which wraps [`crate::memory::LockedBuffer`]).
///
/// Shares the unified page-isolated, [`Purgeable`], and [`ZeroizeOnDrop`] lifecycle with all
/// cryptographic keys in `veil-crypto`, while bulk payload buffers use
/// [`MemoryLockPolicy::NoLock`] so large documents never exhaust OS swap-pinning quotas
/// reserved for key material.
pub type ZeroizingPlaintext = SecretBuffer;

/// Supported authenticated encryption cipher suites for binary-agnostic payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherSuite {
    /// Hardware-accelerated AES-256-GCM (AES-NI / `ARMv8` Crypto Extensions).
    Aes256Gcm = 1,
    /// Constant-time `ChaCha20-Poly1305` for software portability.
    ChaCha20Poly1305 = 2,
}

impl CipherSuite {
    /// Returns the wire-format identifier for this cipher suite.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parses a cipher suite from its wire-format identifier.
    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Returns the canonical algorithm identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    /// Parses a cipher suite from its canonical algorithm identifier string.
    #[must_use]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw {
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Returns the required symmetric key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        KEY_LEN
    }

    /// Returns the required nonce length in bytes.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        NONCE_LEN
    }

    /// Returns the authentication tag length in bytes.
    #[must_use]
    pub const fn tag_len(self) -> usize {
        TAG_LEN
    }

    /// Returns `true` when the current CPU advertises dedicated hardware instructions
    /// for this cipher suite (AES-NI + PCLMULQDQ on `x86`/`x86_64`, `ARMv8` AES on `aarch64`).
    #[must_use]
    pub fn has_hardware_acceleration(self) -> bool {
        match self {
            Self::Aes256Gcm => {
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                {
                    std::arch::is_x86_feature_detected!("aes")
                        && std::arch::is_x86_feature_detected!("pclmulqdq")
                }
                #[cfg(target_arch = "aarch64")]
                {
                    std::arch::is_aarch64_feature_detected!("aes")
                }
                #[cfg(not(any(
                    target_arch = "x86",
                    target_arch = "x86_64",
                    target_arch = "aarch64"
                )))]
                {
                    false
                }
            }
            Self::ChaCha20Poly1305 => false,
        }
    }

    /// Selects [`CipherSuite::Aes256Gcm`] when hardware acceleration is detected on the
    /// host CPU and falls back to [`CipherSuite::ChaCha20Poly1305`] otherwise.
    #[must_use]
    pub fn recommended() -> Self {
        if Self::Aes256Gcm.has_hardware_acceleration() {
            Self::Aes256Gcm
        } else {
            Self::ChaCha20Poly1305
        }
    }
}

impl Default for CipherSuite {
    fn default() -> Self {
        Self::recommended()
    }
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 256-bit symmetric AEAD payload key stored inside a swap-pinned [`SecretBuffer`]
/// (backed by [`crate::memory::LockedBuffer`]).
///
/// Redacts key bytes from [`fmt::Debug`], omits `Serialize` and `Clone` so keys cannot
/// accidentally leave pinned memory, compares in constant time, integrates with
/// [`crate::memory::PurgeRegistry`] via [`Purgeable`], and automatically scrubs and
/// unlocks backing pages on drop.
pub struct PayloadKey {
    bytes: SecretBuffer,
}

impl PayloadKey {
    /// Generates a fresh cryptographically random 256-bit symmetric key via [`OsRng`]
    /// using [`MemoryLockPolicy::BestEffort`].
    pub fn generate() -> Result<Self, CryptoError> {
        Self::generate_with_policy(MemoryLockPolicy::BestEffort)
    }

    /// Generates a fresh cryptographically random 256-bit symmetric key via [`OsRng`]
    /// directly inside a [`SecretBuffer`] governed by `policy`.
    pub fn generate_with_policy(policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let mut bytes = SecretBuffer::zeroed(KEY_LEN, policy)?;
        OsRng.fill_bytes(bytes.as_mut_slice());
        Ok(Self { bytes })
    }

    /// Generates a fresh independent symmetric key for key-rotation workflows,
    /// preserving this key's [`MemoryLockPolicy`].
    pub fn rotate(&self) -> Result<Self, CryptoError> {
        Self::generate_with_policy(self.policy())
    }

    /// Wraps an existing 32-byte [`SecretBuffer`] (e.g. returned by [`crate::envelope::unwrap_key`]
    /// or [`crate::envelope::FileKeyEnvelope::unwrap`]) without copying key bytes.
    pub fn from_secret_buffer(bytes: SecretBuffer) -> Result<Self, CryptoError> {
        let _ = bytes.try_as_array::<KEY_LEN>()?;
        Ok(Self { bytes })
    }

    /// Borrows the underlying pinned [`SecretBuffer`] (for passing directly into key-envelope
    /// wrapping APIs without copying key material).
    #[must_use]
    pub const fn as_secret_buffer(&self) -> &SecretBuffer {
        &self.bytes
    }

    /// Consumes this [`PayloadKey`] and returns its underlying pinned [`SecretBuffer`].
    #[must_use]
    pub fn into_secret_buffer(self) -> SecretBuffer {
        self.bytes
    }

    /// Copies a 32-byte array into a pinned [`PayloadKey`] using [`MemoryLockPolicy::BestEffort`]
    /// and immediately zeroizes the caller-passed stack copy.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self, CryptoError> {
        Self::from_bytes_with_policy(bytes, MemoryLockPolicy::BestEffort)
    }

    /// Copies a 32-byte array into a pinned [`PayloadKey`] under `policy` and immediately
    /// zeroizes the stack copy, even if strict pinning fails.
    pub fn from_bytes_with_policy(
        mut bytes: [u8; KEY_LEN],
        policy: MemoryLockPolicy,
    ) -> Result<Self, CryptoError> {
        let secret = SecretBuffer::from_mut_slice(&mut bytes, policy)?;
        Ok(Self { bytes: secret })
    }

    /// Copies a 32-byte key slice into a pinned [`PayloadKey`] using [`MemoryLockPolicy::BestEffort`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        Self::from_slice_with_policy(slice, MemoryLockPolicy::BestEffort)
    }

    /// Copies a 32-byte key slice into a pinned [`PayloadKey`] under `policy`.
    pub fn from_slice_with_policy(
        slice: &[u8],
        policy: MemoryLockPolicy,
    ) -> Result<Self, CryptoError> {
        if slice.len() != KEY_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: KEY_LEN,
                actual: slice.len(),
            });
        }
        let bytes = SecretBuffer::with_policy(slice, policy)?;
        Ok(Self { bytes })
    }

    /// Clones this key into a distinct page-isolated [`PayloadKey`] under the same policy.
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        Ok(Self {
            bytes: self.bytes.try_clone()?,
        })
    }

    /// Borrows the underlying 32-byte key array, failing closed with [`CryptoError::SecretPurged`]
    /// if the key has been purged.
    pub fn try_as_bytes(&self) -> Result<&[u8; KEY_LEN], CryptoError> {
        self.bytes.try_as_array::<KEY_LEN>()
    }

    /// Borrows the underlying key slice (`&[]` if purged).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Borrows the underlying key slice, failing closed with [`CryptoError::SecretPurged`]
    /// if the key has been purged.
    pub fn try_as_slice(&self) -> Result<&[u8], CryptoError> {
        self.bytes.try_as_slice()
    }

    /// Returns `true` if the backing OS pages are currently pinned against swap.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.bytes.is_locked()
    }

    /// Returns `true` if core-dump exclusion was applied to the backing pages.
    #[must_use]
    pub const fn is_core_dump_excluded(&self) -> bool {
        self.bytes.is_core_dump_excluded()
    }

    /// Returns the active [`MemoryLockPolicy`] for this key.
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.bytes.policy()
    }

    /// Returns `true` if [`PayloadKey::purge`] has been invoked.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.bytes.is_purged()
    }

    /// Immediately overwrites, unlocks, and releases the key's backing pages.
    pub fn purge(&mut self) {
        self.bytes.purge();
    }
}

impl TryFrom<SecretBuffer> for PayloadKey {
    type Error = CryptoError;

    fn try_from(bytes: SecretBuffer) -> Result<Self, Self::Error> {
        Self::from_secret_buffer(bytes)
    }
}

impl From<PayloadKey> for SecretBuffer {
    fn from(key: PayloadKey) -> Self {
        key.into_secret_buffer()
    }
}

impl AsRef<[u8]> for PayloadKey {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Zeroize for PayloadKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for PayloadKey {}

impl Purgeable for PayloadKey {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl ConstantTimeEq for PayloadKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for PayloadKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for PayloadKey {}

impl fmt::Debug for PayloadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PayloadKey([REDACTED; {} bytes, locked={}, purged={}])",
            self.bytes.len(),
            self.is_locked(),
            self.is_purged()
        )
    }
}

/// Generates a fresh 96-bit (12-byte) cryptographically random nonce from [`OsRng`].
#[must_use]
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Derives the unique per-chunk 96-bit nonce by XOR-combining the big-endian 64-bit chunk
/// sequence counter into the trailing 8 bytes of `base_nonce` (HRRV15 STREAM / TLS 1.3).
#[must_use]
pub fn derive_chunk_nonce(base_nonce: &[u8; NONCE_LEN], chunk_index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *base_nonce;
    let seq_bytes = chunk_index.to_be_bytes();
    for (dst, src) in nonce[4..NONCE_LEN].iter_mut().zip(seq_bytes.iter()) {
        *dst ^= *src;
    }
    nonce
}

/// Validates a plaintext chunk size against [`MIN_CHUNK_SIZE`] and [`MAX_CHUNK_SIZE`].
pub fn validate_chunk_size(chunk_size: usize) -> Result<u32, CryptoError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(CryptoError::InvalidChunkSize {
            requested: chunk_size,
            min: MIN_CHUNK_SIZE,
            max: MAX_CHUNK_SIZE,
        });
    }
    u32::try_from(chunk_size).map_err(|_| CryptoError::InvalidChunkSize {
        requested: chunk_size,
        min: MIN_CHUNK_SIZE,
        max: MAX_CHUNK_SIZE,
    })
}

/// Public wire header prepended to every encrypted Veil binary stream.
///
/// Carries strictly format version, cipher suite, chunk framing bound, and the stream's
/// random 96-bit base nonce — zero filenames, extensions, MIME hints, or total lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamHeader {
    /// Envelope format version ([`ENVELOPE_FORMAT_VERSION`]).
    pub version: u16,
    /// AEAD algorithm used to authenticate and encrypt chunks in this stream.
    pub cipher_suite: CipherSuite,
    /// Maximum plaintext bytes permitted in a single chunk frame.
    pub chunk_size: u32,
    /// Fresh 96-bit CSPRNG base nonce for this encryption operation.
    pub base_nonce: [u8; NONCE_LEN],
}

impl StreamHeader {
    /// Constructs a validated [`StreamHeader`] with a fresh CSPRNG base nonce.
    pub fn new(cipher_suite: CipherSuite, chunk_size: usize) -> Result<Self, CryptoError> {
        Self::with_nonce(cipher_suite, chunk_size, generate_nonce())
    }

    /// Constructs a validated [`StreamHeader`] with an explicit 96-bit base nonce.
    pub fn with_nonce(
        cipher_suite: CipherSuite,
        chunk_size: usize,
        base_nonce: [u8; NONCE_LEN],
    ) -> Result<Self, CryptoError> {
        let chunk_size_u32 = validate_chunk_size(chunk_size)?;
        Ok(Self {
            version: ENVELOPE_FORMAT_VERSION,
            cipher_suite,
            chunk_size: chunk_size_u32,
            base_nonce,
        })
    }

    /// Serializes the header into its canonical 23-byte wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&STREAM_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out[6] = self.cipher_suite.id();
        out[7..11].copy_from_slice(&self.chunk_size.to_be_bytes());
        out[11..HEADER_LEN].copy_from_slice(&self.base_nonce);
        out
    }

    /// Parses and validates a [`StreamHeader`] from its 23-byte wire representation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < 4 {
            return Err(CryptoError::TruncatedStream);
        }
        if bytes[0..4] != STREAM_MAGIC {
            return Err(CryptoError::MalformedStream(
                "stream magic mismatch (expected `VEIL`)".to_owned(),
            ));
        }
        if bytes.len() < HEADER_LEN {
            return Err(CryptoError::TruncatedStream);
        }

        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != ENVELOPE_FORMAT_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported stream envelope version {version}"
            )));
        }

        let suite_id = bytes[6];
        let cipher_suite = CipherSuite::from_id(suite_id).ok_or_else(|| {
            CryptoError::UnsupportedFormat(format!("unknown cipher suite id {suite_id}"))
        })?;

        let raw_chunk_size = u32::from_be_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
        let chunk_size_usize = usize::try_from(raw_chunk_size).map_err(|_| {
            CryptoError::MalformedStream("chunk size overflows target usize".to_owned())
        })?;
        let chunk_size = validate_chunk_size(chunk_size_usize)?;

        let mut base_nonce = [0u8; NONCE_LEN];
        base_nonce.copy_from_slice(&bytes[11..HEADER_LEN]);

        Ok(Self {
            version,
            cipher_suite,
            chunk_size,
            base_nonce,
        })
    }
}

/// Inspects the [`StreamHeader`] at the start of an encrypted payload slice without decrypting.
pub fn inspect_header(ciphertext: &[u8]) -> Result<StreamHeader, CryptoError> {
    StreamHeader::from_bytes(ciphertext)
}

enum CipherEngine {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl CipherEngine {
    fn new(
        suite: CipherSuite,
        master_key: &PayloadKey,
        base_nonce: &[u8; NONCE_LEN],
    ) -> Result<Self, CryptoError> {
        let subkey = derive_stream_subkey(suite, master_key, base_nonce)?;
        let subkey_bytes = subkey.try_as_array::<KEY_LEN>()?;
        let engine = match suite {
            CipherSuite::Aes256Gcm => {
                let key = AesKey::<Aes256Gcm>::from_slice(subkey_bytes);
                Self::Aes(Box::new(Aes256Gcm::new(key)))
            }
            CipherSuite::ChaCha20Poly1305 => {
                let key = ChaChaKey::from_slice(subkey_bytes);
                Self::ChaCha(Box::new(ChaCha20Poly1305::new(key)))
            }
        };
        Ok(engine)
    }

    fn encrypt_in_place(
        &self,
        nonce_bytes: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        match self {
            Self::Aes(cipher) => {
                let nonce = AesNonce::from_slice(nonce_bytes);
                let tag = cipher
                    .encrypt_in_place_detached(nonce, aad, buffer)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                let mut out = [0u8; TAG_LEN];
                out.copy_from_slice(tag.as_slice());
                Ok(out)
            }
            Self::ChaCha(cipher) => {
                let nonce = ChaChaNonce::from_slice(nonce_bytes);
                let tag = cipher
                    .encrypt_in_place_detached(nonce, aad, buffer)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                let mut out = [0u8; TAG_LEN];
                out.copy_from_slice(tag.as_slice());
                Ok(out)
            }
        }
    }

    fn decrypt_in_place(
        &self,
        nonce_bytes: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
        tag_bytes: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        match self {
            Self::Aes(cipher) => {
                let nonce = AesNonce::from_slice(nonce_bytes);
                let tag = AesTag::from_slice(tag_bytes);
                cipher
                    .decrypt_in_place_detached(nonce, aad, buffer, tag)
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
            Self::ChaCha(cipher) => {
                let nonce = ChaChaNonce::from_slice(nonce_bytes);
                let tag = ChaChaTag::from_slice(tag_bytes);
                cipher
                    .decrypt_in_place_detached(nonce, aad, buffer, tag)
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
        }
    }
}

/// Derives a per-stream 256-bit AEAD subkey from `(master_key, base_nonce, cipher_suite)`
/// using HKDF-SHA256 directly into a swap-pinned [`SecretBuffer`] honoring `master_key.policy()`.
fn derive_stream_subkey(
    suite: CipherSuite,
    master_key: &PayloadKey,
    base_nonce: &[u8; NONCE_LEN],
) -> Result<SecretBuffer, CryptoError> {
    let key_bytes = master_key.try_as_bytes()?;
    let hk = Hkdf::<Sha256>::new(Some(base_nonce), key_bytes);
    let mut info = [0u8; STREAM_SUBKEY_DOMAIN.len() + 1];
    info[..STREAM_SUBKEY_DOMAIN.len()].copy_from_slice(STREAM_SUBKEY_DOMAIN);
    info[STREAM_SUBKEY_DOMAIN.len()] = suite.id();

    let mut subkey = SecretBuffer::zeroed(KEY_LEN, master_key.policy())?;
    hk.expand(&info, subkey.as_mut_slice()).map_err(|_| {
        CryptoError::KeyDerivationFailed("HKDF-SHA256 stream subkey expansion failed".to_owned())
    })?;
    Ok(subkey)
}

/// Builds the canonical per-chunk AAD binding the stream header, 64-bit sequence index,
/// finality flag, frame length, and length-prefixed external caller AAD.
fn build_chunk_aad(
    header_bytes: &[u8; HEADER_LEN],
    chunk_index: u64,
    flags: u8,
    plaintext_len: u32,
    external_aad: &[u8],
) -> Vec<u8> {
    let ext_len = u64::try_from(external_aad.len()).unwrap_or(u64::MAX);
    let mut aad = Vec::with_capacity(
        CHUNK_AAD_DOMAIN.len() + HEADER_LEN + 8 + 1 + 4 + 8 + external_aad.len(),
    );
    aad.extend_from_slice(CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(header_bytes);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(flags);
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad.extend_from_slice(&ext_len.to_be_bytes());
    aad.extend_from_slice(external_aad);
    aad
}

/// Stateful chunked AEAD encryptor for incremental push/async pipelines.
///
/// Shares the crate's unified [`Purgeable`] / [`ZeroizeOnDrop`] lifecycle: calling
/// [`ChunkEncryptor::purge`] or dropping the encryptor immediately zeroes its cipher
/// key schedule and page-isolated AAD buffer.
pub struct ChunkEncryptor {
    header: StreamHeader,
    header_bytes: [u8; HEADER_LEN],
    engine: Option<CipherEngine>,
    external_aad: SecretBuffer,
    policy: MemoryLockPolicy,
    chunk_index: u64,
    finalized: bool,
}

impl fmt::Debug for ChunkEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkEncryptor")
            .field("header", &self.header)
            .field("chunk_index", &self.chunk_index)
            .field("finalized", &self.finalized)
            .field("purged", &self.is_purged())
            .field("engine", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl ChunkEncryptor {
    /// Initializes a new [`ChunkEncryptor`] with a fresh CSPRNG 96-bit stream nonce.
    ///
    /// Stream subkey derivation honors `key.policy()`, while bulk chunk and AAD buffers use
    /// [`MemoryLockPolicy::NoLock`] (page-isolated + `MADV_DONTDUMP` + `ZeroizeOnDrop`) so
    /// streaming data never starves OS `mlock`/`VirtualLock` quotas reserved for keys.
    pub fn new(
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        aad: &[u8],
        chunk_size: usize,
    ) -> Result<Self, CryptoError> {
        let policy = key.policy();
        let header = StreamHeader::new(cipher_suite, chunk_size)?;
        let header_bytes = header.to_bytes();
        let engine = CipherEngine::new(cipher_suite, key, &header.base_nonce)?;
        // External AAD is public authenticated context rather than secret key material;
        // retain page-isolated + MADV_DONTDUMP + ZeroizeOnDrop protection without
        // consuming a swap-pinned OS page (ADR-005 §3.1.2 peak page budget).
        let external_aad = SecretBuffer::with_policy(aad, BULK_PAYLOAD_LOCK_POLICY)?;
        Ok(Self {
            header,
            header_bytes,
            engine: Some(engine),
            external_aad,
            policy,
            chunk_index: 0,
            finalized: false,
        })
    }

    /// Returns the stream header generated for this encryption session.
    #[must_use]
    pub const fn header(&self) -> &StreamHeader {
        &self.header
    }

    /// Returns the serialized 23-byte wire representation of [`Self::header`].
    #[must_use]
    pub const fn header_bytes(&self) -> &[u8; HEADER_LEN] {
        &self.header_bytes
    }

    /// Returns the number of chunks sealed so far.
    #[must_use]
    pub const fn chunks_sealed(&self) -> u64 {
        self.chunk_index
    }

    /// Returns `true` once the final authenticated chunk has been emitted.
    #[must_use]
    pub const fn is_finalized(&self) -> bool {
        self.finalized
    }

    /// Returns the [`MemoryLockPolicy`] of the initializing [`PayloadKey`].
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.policy
    }

    /// Returns `true` if [`ChunkEncryptor::purge`] has been invoked.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.engine.is_none()
    }

    /// Immediately drops and zeroizes the active cipher state and AAD buffer.
    pub fn purge(&mut self) {
        self.engine = None;
        self.external_aad.purge();
        self.header_bytes.zeroize();
        self.finalized = true;
    }

    /// Encrypts a single plaintext chunk inside a page-isolated [`SecretBuffer`] and returns
    /// its framed wire bytes (`[flags: 1B][plaintext_len: 4B BE][ciphertext][tag: 16B]`).
    ///
    /// Plaintext is never copied into an unpinned `Vec<u8>`; only authenticated ciphertext
    /// bytes are emitted into the returned wire frame.
    pub fn encrypt_chunk(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut seal_buf = SecretBuffer::with_policy(plaintext, BULK_PAYLOAD_LOCK_POLICY)?;
        self.encrypt_chunk_in_place(seal_buf.as_mut_slice(), is_final)
    }

    /// Encrypts `buf` in place inside the caller's existing [`SecretBuffer`] slice (replacing
    /// plaintext with ciphertext directly) and returns the framed wire bytes without
    /// allocating an extra per-chunk [`SecretBuffer`].
    fn encrypt_chunk_in_place(
        &mut self,
        buf: &mut [u8],
        is_final: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        let Some(engine) = self.engine.as_ref() else {
            return Err(CryptoError::SecretPurged);
        };
        if self.finalized {
            return Err(CryptoError::SequenceOverflow);
        }
        let max_chunk = usize::try_from(self.header.chunk_size).unwrap_or(MAX_CHUNK_SIZE);
        if buf.len() > max_chunk {
            return Err(CryptoError::InvalidChunkSize {
                requested: buf.len(),
                min: MIN_CHUNK_SIZE,
                max: max_chunk,
            });
        }
        if !is_final && buf.is_empty() {
            return Err(CryptoError::MalformedStream(
                "non-final AEAD chunk must not be empty".to_owned(),
            ));
        }

        let plaintext_len = u32::try_from(buf.len())
            .map_err(|_| CryptoError::MalformedStream("chunk length exceeds u32".to_owned()))?;
        let flags = if is_final {
            CHUNK_FLAG_FINAL
        } else {
            CHUNK_FLAG_MORE
        };

        let nonce = derive_chunk_nonce(&self.header.base_nonce, self.chunk_index);
        let chunk_aad = build_chunk_aad(
            &self.header_bytes,
            self.chunk_index,
            flags,
            plaintext_len,
            self.external_aad.try_as_slice()?,
        );

        let tag = engine.encrypt_in_place(&nonce, &chunk_aad, buf)?;

        let mut frame = Vec::with_capacity(CHUNK_PREFIX_LEN + buf.len() + TAG_LEN);
        frame.push(flags);
        frame.extend_from_slice(&plaintext_len.to_be_bytes());
        frame.extend_from_slice(buf);
        frame.extend_from_slice(&tag);

        if is_final {
            self.finalized = true;
            self.chunk_index = self.chunk_index.saturating_add(1);
        } else {
            self.chunk_index = self
                .chunk_index
                .checked_add(1)
                .ok_or(CryptoError::SequenceOverflow)?;
        }

        Ok(frame)
    }
}

impl Zeroize for ChunkEncryptor {
    fn zeroize(&mut self) {
        self.purge();
    }
}

impl Drop for ChunkEncryptor {
    fn drop(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for ChunkEncryptor {}

impl Purgeable for ChunkEncryptor {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

/// Stateful chunked AEAD decryptor for incremental frame verification and decryption.
///
/// Decrypts every chunk directly inside a page-isolated, core-dump-excluded
/// [`ZeroizingPlaintext`] ([`SecretBuffer`]) using [`MemoryLockPolicy::NoLock`] and shares
/// the crate's unified [`Purgeable`] / [`ZeroizeOnDrop`] lifecycle.
pub struct ChunkDecryptor {
    header: StreamHeader,
    header_bytes: [u8; HEADER_LEN],
    engine: Option<CipherEngine>,
    external_aad: SecretBuffer,
    policy: MemoryLockPolicy,
    chunk_index: u64,
    finalized: bool,
}

impl fmt::Debug for ChunkDecryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkDecryptor")
            .field("header", &self.header)
            .field("chunk_index", &self.chunk_index)
            .field("finalized", &self.finalized)
            .field("purged", &self.is_purged())
            .field("engine", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl ChunkDecryptor {
    /// Initializes a [`ChunkDecryptor`] from a raw 23-byte wire header.
    ///
    /// Stream subkey derivation honors `key.policy()`, while decrypted [`ZeroizingPlaintext`]
    /// chunks use [`MemoryLockPolicy::NoLock`] (page-isolated + `MADV_DONTDUMP` +
    /// `ZeroizeOnDrop`) to avoid exhausting OS `mlock`/`VirtualLock` key quotas.
    pub fn from_header_bytes(
        key: &PayloadKey,
        aad: &[u8],
        raw_header: &[u8],
    ) -> Result<Self, CryptoError> {
        let policy = key.policy();
        let header = StreamHeader::from_bytes(raw_header)?;
        let header_bytes = header.to_bytes();
        let engine = CipherEngine::new(header.cipher_suite, key, &header.base_nonce)?;
        // External AAD is public authenticated context rather than secret key material;
        // retain page-isolated + MADV_DONTDUMP + ZeroizeOnDrop protection without
        // consuming a swap-pinned OS page (ADR-005 §3.1.2 peak page budget).
        let external_aad = SecretBuffer::with_policy(aad, BULK_PAYLOAD_LOCK_POLICY)?;
        Ok(Self {
            header,
            header_bytes,
            engine: Some(engine),
            external_aad,
            policy,
            chunk_index: 0,
            finalized: false,
        })
    }

    /// Returns the parsed [`StreamHeader`] for this encrypted stream.
    #[must_use]
    pub const fn header(&self) -> &StreamHeader {
        &self.header
    }

    /// Returns `true` once the authenticated final chunk has been verified.
    #[must_use]
    pub const fn is_finalized(&self) -> bool {
        self.finalized
    }

    /// Returns the [`MemoryLockPolicy`] of the initializing [`PayloadKey`].
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.policy
    }

    /// Returns `true` if [`ChunkDecryptor::purge`] has been invoked.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.engine.is_none()
    }

    /// Immediately drops and zeroizes the active cipher state and AAD buffer.
    pub fn purge(&mut self) {
        self.engine = None;
        self.external_aad.purge();
        self.header_bytes.zeroize();
        self.finalized = true;
    }

    /// Authenticates and decrypts a single framed chunk (`[flags][len][ciphertext][tag]`),
    /// returning `(ZeroizingPlaintext, is_final)` in a page-isolated [`SecretBuffer`].
    pub fn decrypt_chunk(
        &mut self,
        frame: &[u8],
    ) -> Result<(ZeroizingPlaintext, bool), CryptoError> {
        if self.engine.is_none() {
            return Err(CryptoError::SecretPurged);
        }
        if self.finalized {
            return Err(CryptoError::MalformedStream(
                "unexpected chunk after authenticated final frame".to_owned(),
            ));
        }
        if frame.len() < CHUNK_PREFIX_LEN + TAG_LEN {
            return Err(CryptoError::TruncatedStream);
        }

        let flags = frame[0];
        let is_final = match flags {
            CHUNK_FLAG_MORE => false,
            CHUNK_FLAG_FINAL => true,
            other => {
                return Err(CryptoError::MalformedStream(format!(
                    "invalid chunk flags byte 0x{other:02x}"
                )));
            }
        };

        let plaintext_len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
        if plaintext_len > self.header.chunk_size {
            return Err(CryptoError::MalformedStream(format!(
                "chunk length {plaintext_len} exceeds stream header bound {}",
                self.header.chunk_size
            )));
        }
        if !is_final && plaintext_len == 0 {
            return Err(CryptoError::MalformedStream(
                "non-final AEAD chunk must not be empty".to_owned(),
            ));
        }

        let plain_len_usize = usize::try_from(plaintext_len).map_err(|_| {
            CryptoError::MalformedStream("chunk length overflows target usize".to_owned())
        })?;
        let expected_frame_len = CHUNK_PREFIX_LEN + plain_len_usize + TAG_LEN;
        if frame.len() < expected_frame_len {
            return Err(CryptoError::TruncatedStream);
        }
        if frame.len() > expected_frame_len {
            return Err(CryptoError::MalformedStream(
                "chunk frame contains unexpected trailing bytes".to_owned(),
            ));
        }

        let ct_end = CHUNK_PREFIX_LEN + plain_len_usize;
        let mut tag_bytes = [0u8; TAG_LEN];
        tag_bytes.copy_from_slice(&frame[ct_end..expected_frame_len]);

        let mut buffer =
            SecretBuffer::with_policy(&frame[CHUNK_PREFIX_LEN..ct_end], BULK_PAYLOAD_LOCK_POLICY)?;
        self.decrypt_slice_in_place(
            flags,
            is_final,
            plaintext_len,
            buffer.as_mut_slice(),
            &tag_bytes,
        )?;
        Ok((buffer, is_final))
    }

    fn decrypt_slice_in_place(
        &mut self,
        flags: u8,
        is_final: bool,
        plaintext_len: u32,
        buf: &mut [u8],
        tag_bytes: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        let Some(engine) = self.engine.as_ref() else {
            return Err(CryptoError::SecretPurged);
        };
        let nonce = derive_chunk_nonce(&self.header.base_nonce, self.chunk_index);
        let chunk_aad = build_chunk_aad(
            &self.header_bytes,
            self.chunk_index,
            flags,
            plaintext_len,
            self.external_aad.try_as_slice()?,
        );

        engine.decrypt_in_place(&nonce, &chunk_aad, buf, tag_bytes)?;

        if is_final {
            self.finalized = true;
            self.chunk_index = self.chunk_index.saturating_add(1);
        } else {
            self.chunk_index = self
                .chunk_index
                .checked_add(1)
                .ok_or(CryptoError::SequenceOverflow)?;
        }

        Ok(())
    }
}

impl Zeroize for ChunkDecryptor {
    fn zeroize(&mut self) {
        self.purge();
    }
}

impl Drop for ChunkDecryptor {
    fn drop(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for ChunkDecryptor {}

impl Purgeable for ChunkDecryptor {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

/// Encrypts an arbitrary raw binary stream (`Read` -> `Write`) using chunked AEAD framing
/// and a fresh 96-bit CSPRNG stream nonce.
///
/// Plaintext read buffers live inside a single reusable page-isolated, core-dump-excluded
/// [`SecretBuffer`] (`MemoryLockPolicy::NoLock`) encrypted in place with zero per-chunk
/// allocations, and scrubbed on drop regardless of success or error.
pub fn encrypt_stream<R: Read, W: Write>(
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    aad: &[u8],
    chunk_size: usize,
    reader: R,
    writer: W,
) -> Result<StreamHeader, CryptoError> {
    encrypt_stream_with_buffer_policy(
        cipher_suite,
        key,
        aad,
        chunk_size,
        BULK_PAYLOAD_LOCK_POLICY,
        reader,
        writer,
    )
}

fn encrypt_stream_with_buffer_policy<R: Read, W: Write>(
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    aad: &[u8],
    chunk_size: usize,
    buffer_policy: MemoryLockPolicy,
    mut reader: R,
    mut writer: W,
) -> Result<StreamHeader, CryptoError> {
    let mut encryptor = ChunkEncryptor::new(cipher_suite, key, aad, chunk_size)?;
    writer.write_all(encryptor.header_bytes())?;

    // Allocate `chunk_size + 1` bytes inside a single page-isolated SecretBuffer:
    // `[..chunk_size]` holds the current plaintext chunk (encrypted in place) and
    // `[chunk_size]` holds the 1-byte lookahead probe identifying the final frame.
    let mut scratch = SecretBuffer::zeroed(chunk_size + 1, buffer_policy)?;
    let mut has_lookahead = false;

    loop {
        let filled = if has_lookahead {
            let buf = scratch.as_mut_slice();
            buf[0] = buf[chunk_size];
            buf[chunk_size] = 0;
            1 + read_up_to_eof(&mut reader, &mut buf[1..chunk_size])?
        } else {
            let buf = scratch.as_mut_slice();
            read_up_to_eof(&mut reader, &mut buf[..chunk_size])?
        };

        if filled == 0 {
            let final_frame = encryptor.encrypt_chunk_in_place(&mut [], true)?;
            writer.write_all(&final_frame)?;
            break;
        }

        if filled < chunk_size {
            let final_frame =
                encryptor.encrypt_chunk_in_place(&mut scratch.as_mut_slice()[..filled], true)?;
            scratch.as_mut_slice()[..filled].zeroize();
            writer.write_all(&final_frame)?;
            break;
        }

        // `filled == chunk_size`: probe 1 byte to determine whether EOF immediately follows.
        let probe_n = read_up_to_eof(
            &mut reader,
            &mut scratch.as_mut_slice()[chunk_size..=chunk_size],
        )?;
        let is_final = probe_n == 0;
        has_lookahead = !is_final;

        let frame = encryptor
            .encrypt_chunk_in_place(&mut scratch.as_mut_slice()[..chunk_size], is_final)?;
        scratch.as_mut_slice()[..chunk_size].zeroize();
        writer.write_all(&frame)?;

        if is_final {
            break;
        }
    }

    writer.flush()?;
    Ok(*encryptor.header())
}

/// Authenticates and decrypts an encrypted binary stream (`Read` -> `Write`).
///
/// Each chunk is verified directly inside a page-isolated, core-dump-excluded
/// [`ZeroizingPlaintext`] ([`SecretBuffer`]) before any plaintext bytes from that chunk are
/// written to `writer`. Truncated streams, reordered chunks, wrong keys, header tampering,
/// and trailing unauthenticated bytes all fail deterministically.
pub fn decrypt_stream<R: Read, W: Write>(
    key: &PayloadKey,
    aad: &[u8],
    mut reader: R,
    mut writer: W,
) -> Result<StreamHeader, CryptoError> {
    let raw_header = read_stream_header_bytes(&mut reader)?;
    let mut decryptor = ChunkDecryptor::from_header_bytes(key, aad, &raw_header)?;

    loop {
        let (plaintext, is_final) = read_and_decrypt_next_chunk(&mut reader, &mut decryptor)?;
        if is_final {
            // Verify clean EOF before flushing final chunk bytes.
            ensure_clean_eof(&mut reader)?;
            writer.write_all(plaintext.as_slice())?;
            writer.flush()?;
            return Ok(*decryptor.header());
        }
        writer.write_all(plaintext.as_slice())?;
    }
}

/// Walks framed chunks in `frames` without allocating or copying to validate framing
/// invariants and compute the exact total plaintext byte length prior to single-buffer
/// decryption.
fn compute_exact_stream_plaintext_len(
    frames: &[u8],
    max_chunk_size: u32,
) -> Result<usize, CryptoError> {
    let mut cursor = frames;
    let mut total_len = 0usize;

    loop {
        if cursor.len() < CHUNK_PREFIX_LEN + TAG_LEN {
            return Err(CryptoError::TruncatedStream);
        }
        let flags = cursor[0];
        let is_final = match flags {
            CHUNK_FLAG_MORE => false,
            CHUNK_FLAG_FINAL => true,
            other => {
                return Err(CryptoError::MalformedStream(format!(
                    "invalid chunk flags byte 0x{other:02x}"
                )));
            }
        };
        let plaintext_len = u32::from_be_bytes([cursor[1], cursor[2], cursor[3], cursor[4]]);
        if plaintext_len > max_chunk_size {
            return Err(CryptoError::MalformedStream(format!(
                "chunk length {plaintext_len} exceeds stream header bound {max_chunk_size}"
            )));
        }
        if !is_final && plaintext_len == 0 {
            return Err(CryptoError::MalformedStream(
                "non-final AEAD chunk must not be empty".to_owned(),
            ));
        }

        let plain_len_usize = usize::try_from(plaintext_len).map_err(|_| {
            CryptoError::MalformedStream("chunk length overflows target usize".to_owned())
        })?;
        let frame_len = CHUNK_PREFIX_LEN
            .checked_add(plain_len_usize)
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or_else(|| {
                CryptoError::MalformedStream("chunk frame length overflow".to_owned())
            })?;
        if cursor.len() < frame_len {
            return Err(CryptoError::TruncatedStream);
        }

        total_len = total_len.checked_add(plain_len_usize).ok_or_else(|| {
            CryptoError::MemoryAllocationFailed("decrypted payload length overflowed".to_owned())
        })?;
        cursor = &cursor[frame_len..];

        if is_final {
            if !cursor.is_empty() {
                return Err(CryptoError::MalformedStream(
                    "unexpected trailing bytes after authenticated final chunk".to_owned(),
                ));
            }
            return Ok(total_len);
        }
    }
}

/// Authenticates and decrypts an in-memory encrypted stream directly into **one**
/// page-isolated, core-dump-excluded [`ZeroizingPlaintext`] ([`SecretBuffer`]) using
/// [`BULK_PAYLOAD_LOCK_POLICY`] (`1.0x` peak memory; zero intermediate chunk allocations).
///
/// If any chunk fails authentication, the single destination [`SecretBuffer`] drops and
/// zeroes all previously decrypted chunks immediately.
pub(crate) fn decrypt_slice_to_secret_buffer(
    key: &PayloadKey,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<ZeroizingPlaintext, CryptoError> {
    decrypt_slice_to_secret_buffer_with_policy(key, aad, ciphertext, BULK_PAYLOAD_LOCK_POLICY)
}

fn decrypt_slice_to_secret_buffer_with_policy(
    key: &PayloadKey,
    aad: &[u8],
    ciphertext: &[u8],
    buffer_policy: MemoryLockPolicy,
) -> Result<ZeroizingPlaintext, CryptoError> {
    if ciphertext.len() < 4 {
        return Err(CryptoError::TruncatedStream);
    }
    if ciphertext[0..4] != STREAM_MAGIC {
        return Err(CryptoError::MalformedStream(
            "stream magic mismatch (expected `VEIL`)".to_owned(),
        ));
    }
    if ciphertext.len() < HEADER_LEN {
        return Err(CryptoError::TruncatedStream);
    }

    let mut decryptor = ChunkDecryptor::from_header_bytes(key, aad, &ciphertext[..HEADER_LEN])?;
    let frames = &ciphertext[HEADER_LEN..];
    let exact_len = compute_exact_stream_plaintext_len(frames, decryptor.header().chunk_size)?;

    let mut out = SecretBuffer::zeroed(exact_len, buffer_policy)?;
    let dst = out.as_mut_slice();
    let mut cursor = frames;
    let mut offset = 0usize;

    loop {
        let flags = cursor[0];
        let is_final = flags == CHUNK_FLAG_FINAL;
        let plaintext_len = u32::from_be_bytes([cursor[1], cursor[2], cursor[3], cursor[4]]);
        let plain_len_usize = usize::try_from(plaintext_len).map_err(|_| {
            CryptoError::MalformedStream("chunk length overflows target usize".to_owned())
        })?;
        let ct_end = CHUNK_PREFIX_LEN + plain_len_usize;
        let frame_end = ct_end + TAG_LEN;

        let mut tag_bytes = [0u8; TAG_LEN];
        tag_bytes.copy_from_slice(&cursor[ct_end..frame_end]);

        let chunk_dst = &mut dst[offset..offset + plain_len_usize];
        chunk_dst.copy_from_slice(&cursor[CHUNK_PREFIX_LEN..ct_end]);
        decryptor.decrypt_slice_in_place(flags, is_final, plaintext_len, chunk_dst, &tag_bytes)?;

        offset += plain_len_usize;
        cursor = &cursor[frame_end..];
        if is_final {
            break;
        }
    }

    Ok(out)
}

/// Streams an encrypted payload under `(old_key, old_aad)` directly into a newly encrypted
/// stream under `(new_cipher, new_key, new_aad, new_chunk_size)` with a fresh CSPRNG nonce.
///
/// Operates in bounded `O(old_chunk_size + new_chunk_size)` page-isolated [`SecretBuffer`]
/// memory (`MemoryLockPolicy::NoLock`) encrypting directly in place so multi-MB and multi-GB
/// blobs can rotate keys, nonces, or cipher suites without full-file buffering or starving OS
/// key-pinning quotas.
#[allow(clippy::too_many_arguments)]
pub fn rotate_stream<R: Read, W: Write>(
    old_key: &PayloadKey,
    old_aad: &[u8],
    new_cipher: CipherSuite,
    new_key: &PayloadKey,
    new_aad: &[u8],
    new_chunk_size: usize,
    mut reader: R,
    mut writer: W,
) -> Result<StreamHeader, CryptoError> {
    let raw_header = read_stream_header_bytes(&mut reader)?;
    let mut decryptor = ChunkDecryptor::from_header_bytes(old_key, old_aad, &raw_header)?;
    let mut encryptor = ChunkEncryptor::new(new_cipher, new_key, new_aad, new_chunk_size)?;
    writer.write_all(encryptor.header_bytes())?;

    let mut accumulator = SecretBuffer::zeroed(new_chunk_size, BULK_PAYLOAD_LOCK_POLICY)?;
    let mut acc_len = 0usize;

    loop {
        let (plaintext, is_final) = read_and_decrypt_next_chunk(&mut reader, &mut decryptor)?;
        if is_final {
            ensure_clean_eof(&mut reader)?;
        }

        let mut remaining = plaintext.as_slice();
        while !remaining.is_empty() {
            if acc_len == new_chunk_size {
                // At least 1 byte follows in `remaining`, so `accumulator` is strictly non-final.
                let frame = encryptor
                    .encrypt_chunk_in_place(&mut accumulator.as_mut_slice()[..acc_len], false)?;
                accumulator.as_mut_slice()[..acc_len].zeroize();
                acc_len = 0;
                writer.write_all(&frame)?;
            }
            let space = new_chunk_size - acc_len;
            let take = space.min(remaining.len());
            accumulator.as_mut_slice()[acc_len..acc_len + take].copy_from_slice(&remaining[..take]);
            acc_len += take;
            remaining = &remaining[take..];
        }

        if is_final {
            let final_frame = encryptor
                .encrypt_chunk_in_place(&mut accumulator.as_mut_slice()[..acc_len], true)?;
            accumulator.as_mut_slice()[..acc_len].zeroize();
            writer.write_all(&final_frame)?;
            writer.flush()?;
            return Ok(*encryptor.header());
        }
    }
}

/// Encrypts an in-memory binary slice using [`DEFAULT_CHUNK_SIZE`] and a fresh CSPRNG nonce.
pub fn encrypt_bytes(
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_bytes_chunked(cipher_suite, key, aad, DEFAULT_CHUNK_SIZE, plaintext)
}

/// Encrypts a small in-memory secret slice (such as a 32-byte or 96-byte device private key
/// payload) keeping the temporary encryption scratch and AAD buffers swap-pinned via the
/// caller-specified [`MemoryLockPolicy`].
///
/// Produces standard Veil AEAD wire framing interoperable with [`decrypt_bytes`],
/// [`decrypt_bytes_pinned`], and [`decrypt_bytes_with_policy`], while sizing the chunk buffer
/// tightly (`plaintext.len().clamp(16, 65536)`) so small secrets consume at most a single pinned
/// OS page.
pub fn encrypt_bytes_with_policy(
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    aad: &[u8],
    plaintext: &[u8],
    policy: MemoryLockPolicy,
) -> Result<Vec<u8>, CryptoError> {
    let chunk_size = plaintext.len().clamp(MIN_CHUNK_SIZE, DEFAULT_CHUNK_SIZE);
    let estimated_chunks = (plaintext.len() / chunk_size).saturating_add(1);
    let framing_overhead = estimated_chunks.saturating_mul(CHUNK_PREFIX_LEN + TAG_LEN);
    let capacity = HEADER_LEN
        .saturating_add(plaintext.len())
        .saturating_add(framing_overhead);
    let mut out = Vec::with_capacity(capacity);
    encrypt_stream_with_buffer_policy(
        cipher_suite,
        key,
        aad,
        chunk_size,
        policy,
        Cursor::new(plaintext),
        &mut out,
    )?;
    Ok(out)
}

/// Encrypts a small in-memory secret slice (such as a 32-byte or 96-byte device private key
/// payload) keeping the temporary encryption scratch and AAD buffers swap-pinned via
/// [`MemoryLockPolicy::BestEffort`].
///
/// Produces standard Veil AEAD wire framing interoperable with both [`decrypt_bytes`] and
/// [`decrypt_bytes_pinned`], while sizing the chunk buffer tightly (`plaintext.len().clamp(16, 65536)`)
/// so small secrets consume at most a single pinned OS page.
pub fn encrypt_bytes_pinned(
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_bytes_with_policy(
        cipher_suite,
        key,
        aad,
        plaintext,
        MemoryLockPolicy::BestEffort,
    )
}

/// Encrypts an in-memory binary slice using an explicit `chunk_size` and fresh CSPRNG nonce.
pub fn encrypt_bytes_chunked(
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    aad: &[u8],
    chunk_size: usize,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_chunk_size(chunk_size)?;
    let estimated_chunks = (plaintext.len() / chunk_size).saturating_add(1);
    let framing_overhead = estimated_chunks.saturating_mul(CHUNK_PREFIX_LEN + TAG_LEN);
    let capacity = HEADER_LEN
        .saturating_add(plaintext.len())
        .saturating_add(framing_overhead);
    let mut out = Vec::with_capacity(capacity);
    encrypt_stream(
        cipher_suite,
        key,
        aad,
        chunk_size,
        Cursor::new(plaintext),
        &mut out,
    )?;
    Ok(out)
}

/// Authenticates and decrypts an in-memory encrypted payload directly into a single
/// page-isolated, core-dump-excluded [`ZeroizingPlaintext`] ([`SecretBuffer`]) using
/// [`MemoryLockPolicy::NoLock`] (`1.0x` peak memory).
pub fn decrypt_bytes(
    key: &PayloadKey,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<ZeroizingPlaintext, CryptoError> {
    decrypt_slice_to_secret_buffer(key, aad, ciphertext)
}

/// Authenticates and decrypts a small in-memory secret payload directly into a
/// [`ZeroizingPlaintext`] ([`SecretBuffer`]) using the caller-specified [`MemoryLockPolicy`].
///
/// When `policy == MemoryLockPolicy::Required`, all intermediate AEAD buffers and the returned
/// plaintext buffer fail closed with [`CryptoError::MemoryLockFailed`] if OS page locking
/// (`mlock` / `VirtualLock`) is denied.
pub fn decrypt_bytes_with_policy(
    key: &PayloadKey,
    aad: &[u8],
    ciphertext: &[u8],
    policy: MemoryLockPolicy,
) -> Result<ZeroizingPlaintext, CryptoError> {
    decrypt_slice_to_secret_buffer_with_policy(key, aad, ciphertext, policy)
}

/// Authenticates and decrypts a small in-memory secret payload directly into a swap-pinned
/// [`ZeroizingPlaintext`] ([`SecretBuffer`]) using [`MemoryLockPolicy::BestEffort`].
///
/// Intended for compact cryptographic secrets (such as encrypted local device keystores) that
/// should remain pinned against OS swap throughout decryption.
pub fn decrypt_bytes_pinned(
    key: &PayloadKey,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<ZeroizingPlaintext, CryptoError> {
    decrypt_bytes_with_policy(key, aad, ciphertext, MemoryLockPolicy::BestEffort)
}

/// Re-encrypts `ciphertext` under the same [`PayloadKey`] and [`CipherSuite`] with a freshly
/// generated CSPRNG 96-bit stream nonce (nonce rotation on save).
pub fn reencrypt_with_nonce_rotation(
    key: &PayloadKey,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let header = inspect_header(ciphertext)?;
    let chunk_size = usize::try_from(header.chunk_size).unwrap_or(DEFAULT_CHUNK_SIZE);
    let mut rotated = Vec::with_capacity(ciphertext.len());
    rotate_stream(
        key,
        aad,
        header.cipher_suite,
        key,
        aad,
        chunk_size,
        Cursor::new(ciphertext),
        &mut rotated,
    )?;
    Ok(rotated)
}

/// Generates a brand-new CSPRNG [`PayloadKey`] (preserving `old_key.policy()`) and
/// re-encrypts `ciphertext` under the new key and a fresh CSPRNG stream nonce
/// (atomic key + nonce rotation on save).
pub fn rotate_payload_key(
    old_key: &PayloadKey,
    old_aad: &[u8],
    new_cipher: Option<CipherSuite>,
    new_aad: &[u8],
    ciphertext: &[u8],
) -> Result<(PayloadKey, Vec<u8>), CryptoError> {
    let old_header = inspect_header(ciphertext)?;
    let suite = new_cipher.unwrap_or(old_header.cipher_suite);
    let chunk_size = usize::try_from(old_header.chunk_size).unwrap_or(DEFAULT_CHUNK_SIZE);
    let new_key = old_key.rotate()?;
    let mut rotated = Vec::with_capacity(ciphertext.len());
    rotate_stream(
        old_key,
        old_aad,
        suite,
        &new_key,
        new_aad,
        chunk_size,
        Cursor::new(ciphertext),
        &mut rotated,
    )?;
    Ok((new_key, rotated))
}

fn read_up_to_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CryptoError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(CryptoError::from(err)),
        }
    }
    Ok(filled)
}

fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), CryptoError> {
    let n = read_up_to_eof(reader, buf)?;
    if n < buf.len() {
        return Err(CryptoError::TruncatedStream);
    }
    Ok(())
}

fn read_stream_header_bytes<R: Read>(reader: &mut R) -> Result<[u8; HEADER_LEN], CryptoError> {
    let mut header = [0u8; HEADER_LEN];
    let magic_n = read_up_to_eof(reader, &mut header[0..4])?;
    if magic_n < 4 {
        return Err(CryptoError::TruncatedStream);
    }
    if header[0..4] != STREAM_MAGIC {
        return Err(CryptoError::MalformedStream(
            "stream magic mismatch (expected `VEIL`)".to_owned(),
        ));
    }
    read_exact_or_truncated(reader, &mut header[4..HEADER_LEN])?;
    Ok(header)
}

fn read_and_decrypt_next_chunk<R: Read>(
    reader: &mut R,
    decryptor: &mut ChunkDecryptor,
) -> Result<(ZeroizingPlaintext, bool), CryptoError> {
    let mut prefix = [0u8; CHUNK_PREFIX_LEN];
    let prefix_n = read_up_to_eof(reader, &mut prefix)?;
    if prefix_n < CHUNK_PREFIX_LEN {
        return Err(CryptoError::TruncatedStream);
    }

    let flags = prefix[0];
    let is_final = match flags {
        CHUNK_FLAG_MORE => false,
        CHUNK_FLAG_FINAL => true,
        other => {
            return Err(CryptoError::MalformedStream(format!(
                "invalid chunk flags byte 0x{other:02x}"
            )));
        }
    };

    let plaintext_len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]);
    if plaintext_len > decryptor.header().chunk_size {
        return Err(CryptoError::MalformedStream(format!(
            "chunk length {plaintext_len} exceeds stream header bound {}",
            decryptor.header().chunk_size
        )));
    }
    if !is_final && plaintext_len == 0 {
        return Err(CryptoError::MalformedStream(
            "non-final AEAD chunk must not be empty".to_owned(),
        ));
    }

    let plain_len_usize = usize::try_from(plaintext_len).map_err(|_| {
        CryptoError::MalformedStream("chunk length overflows target usize".to_owned())
    })?;

    let mut chunk_buf = SecretBuffer::zeroed(plain_len_usize, BULK_PAYLOAD_LOCK_POLICY)?;
    read_exact_or_truncated(reader, chunk_buf.as_mut_slice())?;

    let mut tag_bytes = [0u8; TAG_LEN];
    read_exact_or_truncated(reader, &mut tag_bytes)?;

    decryptor.decrypt_slice_in_place(
        flags,
        is_final,
        plaintext_len,
        chunk_buf.as_mut_slice(),
        &tag_bytes,
    )?;
    Ok((chunk_buf, is_final))
}

fn ensure_clean_eof<R: Read>(reader: &mut R) -> Result<(), CryptoError> {
    let mut trailing = [0u8; 1];
    let extra = read_up_to_eof(reader, &mut trailing)?;
    if extra > 0 {
        return Err(CryptoError::MalformedStream(
            "unexpected trailing bytes after authenticated final chunk".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand::RngCore;

    use super::*;

    const ALL_SUITES: [CipherSuite; 2] = [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305];

    /// Simulates a fragmented network/pipe reader that yields at most `max_step` bytes per `read`.
    struct FragmentedReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_step: usize,
    }

    impl Read for FragmentedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let remaining = self.data.len() - self.pos;
            let n = remaining.min(buf.len()).min(self.max_step.max(1));
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn cipher_suite_round_trips_wire_ids_and_detects_recommended() {
        for suite in ALL_SUITES {
            assert_eq!(CipherSuite::from_id(suite.id()), Some(suite));
            assert_eq!(suite.key_len(), 32);
            assert_eq!(suite.nonce_len(), 12);
            assert_eq!(suite.tag_len(), 16);
        }
        assert_eq!(CipherSuite::from_id(0), None);
        assert_eq!(CipherSuite::from_id(255), None);
        let recommended = CipherSuite::recommended();
        assert!(matches!(
            recommended,
            CipherSuite::Aes256Gcm | CipherSuite::ChaCha20Poly1305
        ));
    }

    #[test]
    fn payload_key_validates_lengths_and_redacts_debug() {
        let key = PayloadKey::generate().unwrap();
        let debug_str = format!("{key:?}");
        assert!(debug_str.contains("REDACTED"));
        assert!(!debug_str.contains(&hex::encode(key.as_slice())));

        assert_eq!(
            PayloadKey::from_slice(&[0u8; 16]),
            Err(CryptoError::InvalidKeyLength {
                expected: KEY_LEN,
                actual: 16
            })
        );
        let cloned = PayloadKey::from_slice(key.as_slice()).unwrap();
        assert_eq!(key, cloned);
    }

    #[test]
    fn round_trip_empty_small_exact_boundary_and_arbitrary_binaries() {
        let key = PayloadKey::generate().unwrap();
        let aad = b"res_01JVEIL:blob_001:v1";
        let chunk_size = 64;

        // Include empty, 1-byte, NUL-heavy PDF/ZIP-like magic bytes, exact chunk multiples, and off-by-one sizes.
        let payloads: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x00],
            b"%PDF-1.7\0\xFF\xFE\x00binary\x00stream".to_vec(),
            vec![0xA5; chunk_size - 1],
            vec![0x5A; chunk_size],
            vec![0x3C; chunk_size + 1],
            vec![0x7E; chunk_size * 3],
            vec![0x81; chunk_size * 3 + 19],
        ];

        for suite in ALL_SUITES {
            for payload in &payloads {
                let ct = encrypt_bytes_chunked(suite, &key, aad, chunk_size, payload).unwrap();
                let header = inspect_header(&ct).unwrap();
                assert_eq!(header.cipher_suite, suite);
                assert_eq!(header.version, ENVELOPE_FORMAT_VERSION);

                let decrypted = decrypt_bytes(&key, aad, &ct).unwrap();
                assert_eq!(decrypted.as_slice(), payload.as_slice());

                // Verify fragmented streaming reader (e.g. 7 bytes per read call).
                let mut streamed_out = Vec::new();
                decrypt_stream(
                    &key,
                    aad,
                    FragmentedReader {
                        data: &ct,
                        pos: 0,
                        max_step: 7,
                    },
                    &mut streamed_out,
                )
                .unwrap();
                assert_eq!(streamed_out, *payload);
            }
        }
    }

    #[test]
    fn round_trip_multi_megabyte_payloads_across_both_suites() {
        // 3.5 MiB pseudo-random binary payload spanning ~56+ 64 KiB chunks.
        let payload_len = 3 * 1024 * 1024 + 512 * 1024 + 137;
        let mut payload = vec![0u8; payload_len];
        OsRng.fill_bytes(&mut payload);

        let key = PayloadKey::generate().unwrap();
        let aad = b"multi-mb-binary-stream";

        for suite in ALL_SUITES {
            let ct = encrypt_bytes(suite, &key, aad, &payload).unwrap();
            let pt = decrypt_bytes(&key, aad, &ct).unwrap();
            assert_eq!(pt.as_slice(), payload.as_slice());
        }
    }

    #[test]
    fn csprng_nonces_are_unique_across_encryptions_and_rotations() {
        let key = PayloadKey::generate().unwrap();
        let aad = b"nonce-uniqueness-test";
        let plaintext = b"identical plaintext saved repeatedly";

        let mut seen_nonces = std::collections::HashSet::new();
        let mut current_ct = encrypt_bytes(CipherSuite::Aes256Gcm, &key, aad, plaintext).unwrap();
        seen_nonces.insert(inspect_header(&current_ct).unwrap().base_nonce);

        for _ in 0..64 {
            let fresh_ct = encrypt_bytes(CipherSuite::Aes256Gcm, &key, aad, plaintext).unwrap();
            assert!(
                seen_nonces.insert(inspect_header(&fresh_ct).unwrap().base_nonce),
                "CSPRNG base_nonce collided"
            );
            assert_ne!(fresh_ct, current_ct);

            current_ct = reencrypt_with_nonce_rotation(&key, aad, &current_ct).unwrap();
            assert!(
                seen_nonces.insert(inspect_header(&current_ct).unwrap().base_nonce),
                "rotated base_nonce collided"
            );
        }

        let recovered = decrypt_bytes(&key, aad, &current_ct).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn key_and_suite_and_chunk_rotation_invalidates_old_key() {
        let old_key = PayloadKey::generate().unwrap();
        let old_aad = b"resource:v1";
        let new_aad = b"resource:v2";
        let mut payload = vec![0u8; 4096 + 33];
        OsRng.fill_bytes(&mut payload);

        let ct_v1 = encrypt_bytes_chunked(CipherSuite::Aes256Gcm, &old_key, old_aad, 128, &payload)
            .unwrap();

        let (new_key, ct_v2) = rotate_payload_key(
            &old_key,
            old_aad,
            Some(CipherSuite::ChaCha20Poly1305),
            new_aad,
            &ct_v1,
        )
        .unwrap();

        assert_ne!(old_key, new_key);
        assert_eq!(
            inspect_header(&ct_v2).unwrap().cipher_suite,
            CipherSuite::ChaCha20Poly1305
        );
        // Old key must fail decryption of rotated ciphertext.
        assert_eq!(
            decrypt_bytes(&old_key, new_aad, &ct_v2),
            Err(CryptoError::AuthenticationFailed)
        );
        // New key with old AAD must also fail.
        assert_eq!(
            decrypt_bytes(&new_key, old_aad, &ct_v2),
            Err(CryptoError::AuthenticationFailed)
        );
        // New key + new AAD recovers exact bytes.
        let recovered = decrypt_bytes(&new_key, new_aad, &ct_v2).unwrap();
        assert_eq!(recovered.as_slice(), payload.as_slice());

        // Also test streaming re-chunking from 128B chunks -> 48B chunks.
        let mut ct_rechunked = Vec::new();
        rotate_stream(
            &new_key,
            new_aad,
            CipherSuite::Aes256Gcm,
            &new_key,
            new_aad,
            48,
            Cursor::new(&ct_v2),
            &mut ct_rechunked,
        )
        .unwrap();
        assert_eq!(inspect_header(&ct_rechunked).unwrap().chunk_size, 48);
        assert_eq!(
            decrypt_bytes(&new_key, new_aad, &ct_rechunked)
                .unwrap()
                .as_slice(),
            payload.as_slice()
        );
    }

    #[test]
    fn tamper_resistance_wrong_key_aad_header_ciphertext_reordering_and_truncation() {
        let key = PayloadKey::generate().unwrap();
        let wrong_key = PayloadKey::generate().unwrap();
        let aad = b"bound-aad-v1";
        let chunk_size = 32;
        // 3 chunks: 32B + 32B + 16B = 80B
        let plaintext: Vec<u8> = (0u8..80).collect();

        for suite in ALL_SUITES {
            let ct = encrypt_bytes_chunked(suite, &key, aad, chunk_size, &plaintext).unwrap();

            // 1. Wrong key fails deterministically.
            assert_eq!(
                decrypt_bytes(&wrong_key, aad, &ct),
                Err(CryptoError::AuthenticationFailed)
            );

            // 2. Wrong AAD fails deterministically.
            assert_eq!(
                decrypt_bytes(&key, b"bound-aad-v2", &ct),
                Err(CryptoError::AuthenticationFailed)
            );

            // 3. Bit flip in ciphertext or authentication tag fails deterministically.
            for idx in HEADER_LEN + CHUNK_PREFIX_LEN..ct.len() {
                let mut mutated = ct.clone();
                mutated[idx] ^= 0x01;
                assert!(
                    decrypt_bytes(&key, aad, &mutated).is_err(),
                    "tampered byte at offset {idx} must fail"
                );
            }

            // 4. Header tampering (nonce byte flip, chunk_size mutation, version/suite mutation).
            let mut bad_nonce_hdr = ct.clone();
            bad_nonce_hdr[HEADER_LEN - 1] ^= 0x80;
            assert_eq!(
                decrypt_bytes(&key, aad, &bad_nonce_hdr),
                Err(CryptoError::AuthenticationFailed)
            );

            let mut bigger_chunk_hdr = ct.clone();
            bigger_chunk_hdr[7..11].copy_from_slice(&64u32.to_be_bytes());
            assert_eq!(
                decrypt_bytes(&key, aad, &bigger_chunk_hdr),
                Err(CryptoError::AuthenticationFailed)
            );

            let mut bad_version_hdr = ct.clone();
            bad_version_hdr[4..6].copy_from_slice(&99u16.to_be_bytes());
            assert!(matches!(
                decrypt_bytes(&key, aad, &bad_version_hdr),
                Err(CryptoError::UnsupportedFormat(_))
            ));

            // 5. Reordering chunk 0 and chunk 1 fails deterministically.
            let frame0_len = CHUNK_PREFIX_LEN + 32 + TAG_LEN;
            let frame0_start = HEADER_LEN;
            let frame1_start = frame0_start + frame0_len;
            let frame2_start = frame1_start + frame0_len;

            let mut reordered = Vec::with_capacity(ct.len());
            reordered.extend_from_slice(&ct[..HEADER_LEN]);
            reordered.extend_from_slice(&ct[frame1_start..frame2_start]);
            reordered.extend_from_slice(&ct[frame0_start..frame1_start]);
            reordered.extend_from_slice(&ct[frame2_start..]);
            assert_eq!(
                decrypt_bytes(&key, aad, &reordered),
                Err(CryptoError::AuthenticationFailed)
            );

            // 6. Dropping the final chunk (truncating cleanly at chunk boundary!) fails with TruncatedStream.
            let truncated_at_boundary = &ct[..frame2_start];
            assert_eq!(
                decrypt_bytes(&key, aad, truncated_at_boundary),
                Err(CryptoError::TruncatedStream)
            );

            // 7. Flipping chunk 0's flag from MORE -> FINAL and truncating remaining chunks fails AAD check.
            let mut forged_final = ct[..frame1_start].to_vec();
            forged_final[frame0_start] = CHUNK_FLAG_FINAL;
            assert_eq!(
                decrypt_bytes(&key, aad, &forged_final),
                Err(CryptoError::AuthenticationFailed)
            );

            // 8. Appending trailing garbage after the final chunk fails.
            let mut trailing = ct.clone();
            trailing.push(0xFF);
            assert!(matches!(
                decrypt_bytes(&key, aad, &trailing),
                Err(CryptoError::MalformedStream(_))
            ));
        }
    }

    #[test]
    fn invalid_chunk_sizes_fail_before_allocation() {
        let key = PayloadKey::generate().unwrap();
        let payload = vec![0xAB; 256 * 1024];

        for bad_chunk_size in [0, 1, MIN_CHUNK_SIZE - 1, MAX_CHUNK_SIZE + 1, usize::MAX] {
            assert_eq!(
                encrypt_bytes_chunked(
                    CipherSuite::Aes256Gcm,
                    &key,
                    b"aad",
                    bad_chunk_size,
                    &payload,
                ),
                Err(CryptoError::InvalidChunkSize {
                    requested: bad_chunk_size,
                    min: MIN_CHUNK_SIZE,
                    max: MAX_CHUNK_SIZE,
                })
            );
        }
    }

    #[test]
    fn pinned_lifecycle_and_purge_fail_closed_across_aead_types() {
        use crate::memory::{PurgeReason, PurgeRegistry};

        let registry = PurgeRegistry::new();
        let key = PayloadKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
        let aad = b"pinned-lifecycle-aad";
        let plaintext = b"classified-pinned-document-body-payload";

        let ct = encrypt_bytes_chunked(CipherSuite::Aes256Gcm, &key, aad, 16, plaintext).unwrap();
        let decrypted: ZeroizingPlaintext = decrypt_bytes(&key, aad, &ct).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
        assert_eq!(decrypted.policy(), MemoryLockPolicy::NoLock);
        assert!(!decrypted.is_locked());

        let mut encryptor =
            ChunkEncryptor::new(CipherSuite::ChaCha20Poly1305, &key, aad, 32).unwrap();
        let mut decryptor =
            ChunkDecryptor::from_header_bytes(&key, aad, &ct[..HEADER_LEN]).unwrap();

        let key_handle = registry.register_secret(key);
        let pt_handle = registry.register_secret(decrypted);

        let report = registry.on_file_close();
        assert_eq!(report.reason, PurgeReason::FileClose);
        assert_eq!(report.purged_targets, 2);
        assert!(key_handle.is_purged());
        assert!(pt_handle.is_purged());

        key_handle.with_lock(|k| {
            assert_eq!(k.try_as_bytes(), Err(CryptoError::SecretPurged));
            assert_eq!(
                encrypt_bytes(CipherSuite::Aes256Gcm, k, aad, plaintext),
                Err(CryptoError::SecretPurged)
            );
            assert_eq!(decrypt_bytes(k, aad, &ct), Err(CryptoError::SecretPurged));
        });

        pt_handle.with_lock(|pt| {
            assert_eq!(pt.try_as_slice(), Err(CryptoError::SecretPurged));
            assert!(pt.is_empty());
        });

        encryptor.purge();
        assert!(encryptor.is_purged());
        assert_eq!(
            encryptor.encrypt_chunk(b"after-purge", true),
            Err(CryptoError::SecretPurged)
        );

        decryptor.purge();
        assert!(decryptor.is_purged());
        assert_eq!(
            decryptor.decrypt_chunk(&ct[HEADER_LEN..]),
            Err(CryptoError::SecretPurged)
        );
    }

    #[test]
    fn pinned_small_secret_aead_roundtrip_and_interop() {
        let key = PayloadKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
        let aad = b"veil-keystore-v2-aad";
        let secret_payload = [0x5Au8; 96];

        let ct = encrypt_bytes_pinned(CipherSuite::Aes256Gcm, &key, aad, &secret_payload).unwrap();
        let decrypted_pinned = decrypt_bytes_pinned(&key, aad, &ct).unwrap();
        assert_eq!(decrypted_pinned.policy(), MemoryLockPolicy::BestEffort);
        assert_eq!(decrypted_pinned.as_slice(), &secret_payload);

        // Interoperable with standard decrypt_bytes and legacy encrypt_bytes ciphertexts.
        let decrypted_std = decrypt_bytes(&key, aad, &ct).unwrap();
        assert_eq!(decrypted_std.as_slice(), &secret_payload);

        let legacy_ct = encrypt_bytes(CipherSuite::Aes256Gcm, &key, aad, &secret_payload).unwrap();
        let decrypted_legacy_pinned = decrypt_bytes_pinned(&key, aad, &legacy_ct).unwrap();
        assert_eq!(
            decrypted_legacy_pinned.policy(),
            MemoryLockPolicy::BestEffort
        );
        assert_eq!(decrypted_legacy_pinned.as_slice(), &secret_payload);
    }

    #[test]
    fn decrypt_bytes_with_policy_honors_required_and_fails_closed_on_denial() {
        #[cfg(unix)]
        const CHILD_ENV: &str = "VEIL_TEST_AEAD_DECRYPT_LOCK_POLICY_CHILD";

        #[cfg(unix)]
        if std::env::var_os(CHILD_ENV).is_some() {
            let key = PayloadKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
            let aad = b"veil-keystore-v2-required-aad";
            let secret_payload = [0xA5u8; 96];
            let ct = encrypt_bytes_with_policy(
                CipherSuite::Aes256Gcm,
                &key,
                aad,
                &secret_payload,
                MemoryLockPolicy::BestEffort,
            )
            .unwrap();

            let lowered = crate::memory::lower_soft_rlimit_memlock_to_zero_for_test();
            if lowered
                && matches!(
                    crate::SecretBuffer::zeroed(32, MemoryLockPolicy::Required),
                    Err(CryptoError::MemoryLockFailed(_))
                )
            {
                assert!(matches!(
                    decrypt_bytes_with_policy(&key, aad, &ct, MemoryLockPolicy::Required),
                    Err(CryptoError::MemoryLockFailed(_))
                ));
                let best_effort =
                    decrypt_bytes_with_policy(&key, aad, &ct, MemoryLockPolicy::BestEffort)
                        .unwrap();
                assert_eq!(best_effort.policy(), MemoryLockPolicy::BestEffort);
                assert!(!best_effort.is_locked());
                assert_eq!(best_effort.as_slice(), &secret_payload);
            }
            return;
        }

        let key = PayloadKey::generate_with_policy(MemoryLockPolicy::Required).unwrap();
        let aad = b"veil-keystore-v2-required-aad";
        let secret_payload = [0xA5u8; 96];
        let ct = encrypt_bytes_with_policy(
            CipherSuite::Aes256Gcm,
            &key,
            aad,
            &secret_payload,
            MemoryLockPolicy::Required,
        )
        .unwrap();
        let pt = decrypt_bytes_with_policy(&key, aad, &ct, MemoryLockPolicy::Required).unwrap();
        assert_eq!(pt.policy(), MemoryLockPolicy::Required);
        assert!(pt.is_locked());
        assert_eq!(pt.as_slice(), &secret_payload);

        #[cfg(unix)]
        {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new(exe)
                .env(CHILD_ENV, "1")
                .arg("--exact")
                .arg("aead::tests::decrypt_bytes_with_policy_honors_required_and_fails_closed_on_denial")
                .arg("--nocapture")
                .status()
                .unwrap();
            assert!(
                status.success(),
                "RLIMIT_MEMLOCK=0 child subprocess failed with status {status}"
            );
        }
    }

    proptest! {
        #[test]
        fn prop_streaming_roundtrip_and_tamper_detection(
            use_chacha in any::<bool>(),
            chunk_size in MIN_CHUNK_SIZE..=512usize,
            aad in proptest::collection::vec(any::<u8>(), 0..64),
            plaintext in proptest::collection::vec(any::<u8>(), 0..4096),
            flip_offset in any::<usize>(),
        ) {
            let suite = if use_chacha {
                CipherSuite::ChaCha20Poly1305
            } else {
                CipherSuite::Aes256Gcm
            };
            let key = PayloadKey::generate().unwrap();

            let ciphertext = encrypt_bytes_chunked(suite, &key, &aad, chunk_size, &plaintext).unwrap();
            let recovered = decrypt_bytes(&key, &aad, &ciphertext).unwrap();
            prop_assert_eq!(recovered.as_slice(), plaintext.as_slice());

            // Flipping any byte anywhere in ciphertext must deterministically fail decryption.
            let idx = flip_offset % ciphertext.len();
            let mut corrupted = ciphertext.clone();
            corrupted[idx] ^= 0x01;
            prop_assert!(decrypt_bytes(&key, &aad, &corrupted).is_err());

            // Truncating at any prefix strictly shorter than ciphertext must fail.
            let trunc_len = flip_offset % ciphertext.len();
            prop_assert!(decrypt_bytes(&key, &aad, &ciphertext[..trunc_len]).is_err());
        }
    }

    #[test]
    fn cipher_suite_from_str_name_roundtrips_canonical_names() {
        assert_eq!(
            CipherSuite::from_str_name(CipherSuite::Aes256Gcm.as_str()),
            Some(CipherSuite::Aes256Gcm)
        );
        assert_eq!(
            CipherSuite::from_str_name(CipherSuite::ChaCha20Poly1305.as_str()),
            Some(CipherSuite::ChaCha20Poly1305)
        );
        assert_eq!(CipherSuite::from_str_name("AES-256-GCM"), None);
        assert_eq!(CipherSuite::from_str_name("unknown"), None);
    }
}
