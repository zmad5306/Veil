//! Zero-knowledge encrypted document metadata and opaque blob naming schema.
//!
//! Implements Story #5 (HLR §1, §2):
//! - [`OpaqueBlobName`] & [`BlobNamingKey`]: random (`UUIDv4`) and keyed-hash (HKDF-SHA256)
//!   opaque storage identifiers with zero leakage of original filenames, extensions, or
//!   directory hierarchies.
//! - [`DocumentMetadata`] & [`EncryptedMetadata`]: client-side document manifest (original
//!   filename, normalized virtual path, MIME/content-type hint, monotonic version, UTC
//!   timestamps, optional plaintext size, and custom attributes) padded to fixed blocks inside
//!   swap-pinned [`SecretBuffer`] pages and sealed with AEAD + domain-separated AAD.
//! - [`SealedBlob`]: atomic persisted storage envelope binding an [`OpaqueBlobName`], an
//!   [`EncryptedMetadata`] header, and a streaming AEAD payload into a single opaque
//!   `application/octet-stream` object whose decrypted body lives strictly in pinned
//!   [`ZeroizingPlaintext`] ([`SecretBuffer`]) memory.

use core::fmt;
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::{Uuid, Version as UuidVersion};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CryptoError;
use crate::aead::{
    BULK_PAYLOAD_LOCK_POLICY, CipherSuite, DEFAULT_CHUNK_SIZE, KEY_LEN, PayloadKey,
    ZeroizingPlaintext, decrypt_bytes, decrypt_slice_to_secret_buffer, decrypt_stream,
    encrypt_bytes, encrypt_stream,
};
use crate::memory::{MemoryLockPolicy, Purgeable, SecretBuffer};

/// Current binary schema version for [`EncryptedMetadata`].
pub const METADATA_SCHEMA_VERSION: u16 = 1;

/// 4-byte wire magic prefix for standalone [`EncryptedMetadata`] headers.
pub const METADATA_MAGIC: [u8; 4] = *b"VMET";

/// 4-byte wire magic prefix for combined [`SealedBlob`] objects.
pub const SEALED_BLOB_MAGIC: [u8; 4] = *b"VBLB";

/// Current wire format version for [`SealedBlob`] objects.
pub const SEALED_BLOB_VERSION: u16 = 1;

/// Mandatory prefix on every [`OpaqueBlobName`].
pub const OPAQUE_BLOB_PREFIX: &str = "blob_";

/// Maximum byte length of an [`OpaqueBlobName`] (matches `veil-storage` `MAX_BLOB_ID_LEN`).
pub const MAX_OPAQUE_BLOB_NAME_LEN: usize = 128;

/// Block-padding quantum (256 bytes) applied to serialized metadata prior to encryption
/// to conceal exact filename and virtual-path lengths.
const METADATA_PADDING_BLOCK: usize = 256;

/// Hard upper bound on serialized metadata wire size (1 MiB) to reject malformed frames early.
const MAX_ENCRYPTED_METADATA_LEN: usize = 1024 * 1024;

const BLOB_NAMING_SALT: &[u8] = b"veil-opaque-blob-naming-salt-v1";
const BLOB_NAMING_DOMAIN: &[u8] = b"veil-opaque-blob-name-v1";
const METADATA_AAD_DOMAIN: &[u8] = b"veil-encrypted-metadata-aad-v1";
const SEALED_BLOB_META_DOMAIN: &[u8] = b"veil-sealed-blob-meta-v1";
const SEALED_BLOB_BODY_DOMAIN: &[u8] = b"veil-sealed-blob-body-v1";

/// 256-bit secret key used to derive deterministic, uncorrelatable [`OpaqueBlobName`]s,
/// stored inside a swap-pinned [`SecretBuffer`] (backed by [`crate::memory::LockedBuffer`]).
///
/// Redacts key bytes in [`fmt::Debug`], compares in constant time, integrates with
/// [`crate::memory::PurgeRegistry`] via [`Purgeable`], and scrubs/unlocks backing pages on drop.
pub struct BlobNamingKey {
    bytes: SecretBuffer,
}

impl BlobNamingKey {
    /// Generates a fresh 256-bit [`BlobNamingKey`] from [`OsRng`] using [`MemoryLockPolicy::BestEffort`].
    pub fn generate() -> Result<Self, CryptoError> {
        Self::generate_with_policy(MemoryLockPolicy::BestEffort)
    }

    /// Generates a fresh 256-bit [`BlobNamingKey`] from [`OsRng`] inside a [`SecretBuffer`]
    /// governed by `policy`.
    pub fn generate_with_policy(policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let mut bytes = SecretBuffer::zeroed(KEY_LEN, policy)?;
        OsRng.fill_bytes(bytes.as_mut_slice());
        Ok(Self { bytes })
    }

    /// Wraps an existing 32-byte [`SecretBuffer`] (e.g. derived via [`crate::envelope::derive_subkey`])
    /// without copying key bytes.
    pub fn from_secret_buffer(bytes: SecretBuffer) -> Result<Self, CryptoError> {
        let _ = bytes.try_as_array::<KEY_LEN>()?;
        Ok(Self { bytes })
    }

    /// Borrows the underlying pinned [`SecretBuffer`].
    #[must_use]
    pub const fn as_secret_buffer(&self) -> &SecretBuffer {
        &self.bytes
    }

    /// Consumes this [`BlobNamingKey`] and returns its underlying pinned [`SecretBuffer`].
    #[must_use]
    pub fn into_secret_buffer(self) -> SecretBuffer {
        self.bytes
    }

    /// Copies a 32-byte array into a pinned [`BlobNamingKey`] using [`MemoryLockPolicy::BestEffort`]
    /// and immediately zeroizes the caller-passed stack copy.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self, CryptoError> {
        Self::from_bytes_with_policy(bytes, MemoryLockPolicy::BestEffort)
    }

    /// Copies a 32-byte array into a pinned [`BlobNamingKey`] under `policy` and immediately
    /// zeroizes the stack copy, even if strict pinning fails.
    pub fn from_bytes_with_policy(
        mut bytes: [u8; KEY_LEN],
        policy: MemoryLockPolicy,
    ) -> Result<Self, CryptoError> {
        let secret = SecretBuffer::from_mut_slice(&mut bytes, policy)?;
        Ok(Self { bytes: secret })
    }

    /// Copies a 32-byte slice into a pinned [`BlobNamingKey`] using [`MemoryLockPolicy::BestEffort`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        Self::from_slice_with_policy(slice, MemoryLockPolicy::BestEffort)
    }

    /// Copies a 32-byte slice into a pinned [`BlobNamingKey`] under `policy`.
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

    /// Clones this key into a distinct page-isolated [`BlobNamingKey`] under the same policy.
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

    /// Borrows the underlying naming key slice (`&[]` if purged).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Borrows the underlying naming key slice, failing closed with [`CryptoError::SecretPurged`]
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

    /// Returns `true` if [`BlobNamingKey::purge`] has been invoked.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.bytes.is_purged()
    }

    /// Immediately overwrites, unlocks, and releases the key's backing pages.
    pub fn purge(&mut self) {
        self.bytes.purge();
    }
}

impl TryFrom<SecretBuffer> for BlobNamingKey {
    type Error = CryptoError;

    fn try_from(bytes: SecretBuffer) -> Result<Self, Self::Error> {
        Self::from_secret_buffer(bytes)
    }
}

impl From<BlobNamingKey> for SecretBuffer {
    fn from(key: BlobNamingKey) -> Self {
        key.into_secret_buffer()
    }
}

impl AsRef<[u8]> for BlobNamingKey {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Zeroize for BlobNamingKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for BlobNamingKey {}

impl Purgeable for BlobNamingKey {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl ConstantTimeEq for BlobNamingKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for BlobNamingKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for BlobNamingKey {}

impl fmt::Debug for BlobNamingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BlobNamingKey([REDACTED; {} bytes, locked={}, purged={}])",
            self.bytes.len(),
            self.is_locked(),
            self.is_purged()
        )
    }
}

/// Validated opaque identifier for an encrypted storage blob.
///
/// Guarantees zero syntactic or semantic leakage of filenames, file extensions, or folder
/// structures: only `blob_<uuid-v4>` (random) and `blob_<64-lowercase-hex>` (keyed SHA-256
/// HKDF digest) forms are accepted. Compatible with `veil_storage::BlobId`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OpaqueBlobName(String);

impl OpaqueBlobName {
    /// Generates a random CSPRNG `UUIDv4`-backed opaque blob name (`blob_<uuid-v4>`).
    #[must_use]
    pub fn random() -> Self {
        let id = Uuid::new_v4();
        Self(format!("{OPAQUE_BLOB_PREFIX}{id}"))
    }

    /// Deterministically derives a 256-bit keyed-hash opaque blob name (`blob_<64-hex>`)
    /// from `key` and arbitrary `domain_input` bytes using HKDF-SHA256 inside swap-pinned
    /// intermediate buffers.
    pub fn derive_keyed(key: &BlobNamingKey, domain_input: &[u8]) -> Result<Self, CryptoError> {
        let key_bytes = key.try_as_bytes()?;
        let hk = Hkdf::<Sha256>::new(Some(BLOB_NAMING_SALT), key_bytes);
        let input_len = u64::try_from(domain_input.len()).unwrap_or(u64::MAX);

        let info_len = BLOB_NAMING_DOMAIN
            .len()
            .checked_add(8)
            .and_then(|n| n.checked_add(domain_input.len()))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata("blob naming domain input length overflow".to_owned())
            })?;
        let mut info = SecretBuffer::zeroed(info_len, BULK_PAYLOAD_LOCK_POLICY)?;
        {
            let dst = info.as_mut_slice();
            let dlen = BLOB_NAMING_DOMAIN.len();
            dst[..dlen].copy_from_slice(BLOB_NAMING_DOMAIN);
            dst[dlen..dlen + 8].copy_from_slice(&input_len.to_be_bytes());
            dst[dlen + 8..].copy_from_slice(domain_input);
        }

        let mut digest = [0u8; 32];
        hk.expand(info.as_slice(), &mut digest).map_err(|_| {
            CryptoError::KeyDerivationFailed("HKDF-SHA256 blob naming expansion failed".to_owned())
        })?;
        Ok(Self(format!("{OPAQUE_BLOB_PREFIX}{}", hex::encode(digest))))
    }

    /// Derives an uncorrelatable version-scoped [`OpaqueBlobName`] from a document's
    /// virtual path and monotonic revision number.
    ///
    /// Sibling files in the same virtual directory and distinct versions of the same file
    /// map to completely independent 256-bit opaque identifiers.
    pub fn derive_for_document(
        key: &BlobNamingKey,
        virtual_path: &str,
        version: u64,
    ) -> Result<Self, CryptoError> {
        let path_bytes = virtual_path.as_bytes();
        let path_len = u64::try_from(path_bytes.len()).unwrap_or(u64::MAX);
        let input_len = 8usize
            .checked_add(path_bytes.len())
            .and_then(|n| n.checked_add(8))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata("virtual path length overflow".to_owned())
            })?;
        let mut input = SecretBuffer::zeroed(input_len, BULK_PAYLOAD_LOCK_POLICY)?;
        {
            let dst = input.as_mut_slice();
            dst[..8].copy_from_slice(&path_len.to_be_bytes());
            dst[8..8 + path_bytes.len()].copy_from_slice(path_bytes);
            dst[8 + path_bytes.len()..].copy_from_slice(&version.to_be_bytes());
        }
        Self::derive_keyed(key, input.as_slice())
    }

    /// Validates that `raw` conforms to Veil's strict opaque blob naming grammar
    /// (`blob_<uuid-v4>` or `blob_<64-lowercase-hex>`), rejecting any extensions,
    /// path separators, or human-readable words.
    pub fn parse(raw: impl Into<String>) -> Result<Self, CryptoError> {
        let candidate = raw.into();
        if candidate.len() > MAX_OPAQUE_BLOB_NAME_LEN {
            return Err(CryptoError::InvalidMetadata(
                "opaque blob name exceeds maximum length".to_owned(),
            ));
        }
        let Some(suffix) = candidate.strip_prefix(OPAQUE_BLOB_PREFIX) else {
            return Err(CryptoError::InvalidMetadata(format!(
                "opaque blob name must start with `{OPAQUE_BLOB_PREFIX}`"
            )));
        };

        let is_keyed_digest = suffix.len() == 64
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));

        let is_canonical_uuid_v4 = suffix.len() == 36
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
            && Uuid::try_parse(suffix).is_ok_and(|u| u.get_version() == Some(UuidVersion::Random));

        if !is_keyed_digest && !is_canonical_uuid_v4 {
            return Err(CryptoError::InvalidMetadata(
                "opaque blob name must be `blob_<uuid-v4>` or `blob_<64-lowercase-hex>`".to_owned(),
            ));
        }

        Ok(Self(candidate))
    }

    /// Returns the opaque blob identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for OpaqueBlobName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for OpaqueBlobName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for OpaqueBlobName {
    type Error = CryptoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<OpaqueBlobName> for String {
    fn from(name: OpaqueBlobName) -> Self {
        name.0
    }
}

/// Client-side plaintext document metadata manifest.
///
/// Never transmitted in plaintext to the Orchestration Server or storage backends.
/// Automatically zeroizes all string fields and attributes when dropped, and redacts
/// sensitive fields in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMetadata {
    /// Original leaf filename including extension (e.g. `"Q4_Financials.xlsx"`).
    pub original_filename: String,
    /// Canonical normalized client-side virtual path (e.g. `"/Finance/2026/Q4_Financials.xlsx"`).
    pub virtual_path: String,
    /// Client-side MIME / content-type rendering hint (e.g. `"application/pdf"`).
    #[serde(alias = "content_type")]
    pub mime_hint: String,
    /// Monotonic document revision starting at `1`.
    pub version: u64,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
    /// UTC last-modification timestamp (`>= created_at`).
    pub modified_at: DateTime<Utc>,
    /// Optional exact plaintext payload size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_size: Option<u64>,
    /// Optional client-only key/value metadata tags.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_attributes: BTreeMap<String, String>,
}

impl DocumentMetadata {
    /// Constructs and validates a [`DocumentMetadata`] manifest.
    pub fn new(
        original_filename: impl Into<String>,
        virtual_path: impl Into<String>,
        mime_hint: impl Into<String>,
        version: u64,
        created_at: DateTime<Utc>,
        modified_at: DateTime<Utc>,
    ) -> Result<Self, CryptoError> {
        let meta = Self {
            original_filename: original_filename.into(),
            virtual_path: virtual_path.into(),
            mime_hint: mime_hint.into(),
            version,
            created_at,
            modified_at,
            plaintext_size: None,
            custom_attributes: BTreeMap::new(),
        };
        meta.validate()?;
        Ok(meta)
    }

    /// Creates a version-1 [`DocumentMetadata`] manifest from a normalized virtual path,
    /// extracting the leaf filename automatically and stamping `Utc::now()`.
    pub fn from_virtual_path(
        virtual_path: impl Into<String>,
        mime_hint: impl Into<String>,
        plaintext_size: Option<u64>,
    ) -> Result<Self, CryptoError> {
        let vpath = virtual_path.into();
        let filename = vpath
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "virtual path must contain a non-empty leaf filename".to_owned(),
                )
            })?
            .to_owned();
        let now = Utc::now();
        let mut meta = Self::new(filename, vpath, mime_hint, 1, now, now)?;
        meta.plaintext_size = plaintext_size;
        Ok(meta)
    }

    /// Returns the client-side MIME / content-type hint.
    #[must_use]
    pub fn content_type(&self) -> &str {
        &self.mime_hint
    }

    /// Validates all structural invariants of this metadata manifest.
    pub fn validate(&self) -> Result<(), CryptoError> {
        validate_filename(&self.original_filename)?;
        validate_virtual_path(&self.virtual_path)?;
        validate_mime_hint(&self.mime_hint)?;
        if self.version == 0 {
            return Err(CryptoError::InvalidMetadata(
                "document metadata version must be >= 1".to_owned(),
            ));
        }
        if self.modified_at < self.created_at {
            return Err(CryptoError::InvalidMetadata(
                "modified_at timestamp precedes created_at".to_owned(),
            ));
        }
        for (k, v) in &self.custom_attributes {
            if k.is_empty() || k.contains('\0') || v.contains('\0') {
                return Err(CryptoError::InvalidMetadata(
                    "custom metadata attributes must not contain empty keys or NUL bytes"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Increments `version` monotonically and updates `modified_at` and `plaintext_size`.
    pub fn record_revision(
        &mut self,
        modified_at: DateTime<Utc>,
        plaintext_size: Option<u64>,
    ) -> Result<(), CryptoError> {
        if modified_at < self.created_at {
            return Err(CryptoError::InvalidMetadata(
                "modified_at timestamp precedes created_at".to_owned(),
            ));
        }
        self.version = self.version.checked_add(1).ok_or_else(|| {
            CryptoError::InvalidMetadata("document metadata version overflow".to_owned())
        })?;
        self.modified_at = modified_at;
        self.plaintext_size = plaintext_size;
        Ok(())
    }
    /// Immediately scrubs all sensitive fields, timestamps, and custom attributes.
    pub fn purge(&mut self) {
        self.zeroize();
    }

    /// Returns `true` if [`DocumentMetadata::purge`] or [`Zeroize::zeroize`] has scrubbed
    /// all fields of this manifest.
    #[must_use]
    pub fn is_purged(&self) -> bool {
        self.original_filename.is_empty()
            && self.virtual_path.is_empty()
            && self.mime_hint.is_empty()
            && self.version == 0
            && self.plaintext_size.is_none()
            && self.custom_attributes.is_empty()
    }
}

impl Zeroize for DocumentMetadata {
    fn zeroize(&mut self) {
        self.original_filename.zeroize();
        self.virtual_path.zeroize();
        self.mime_hint.zeroize();
        self.version.zeroize();
        self.created_at = DateTime::UNIX_EPOCH;
        self.modified_at = DateTime::UNIX_EPOCH;
        if let Some(size) = &mut self.plaintext_size {
            size.zeroize();
        }
        self.plaintext_size = None;
        while let Some((mut key, mut val)) = self.custom_attributes.pop_first() {
            key.zeroize();
            val.zeroize();
        }
    }
}

impl Drop for DocumentMetadata {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DocumentMetadata {}

impl Purgeable for DocumentMetadata {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl fmt::Debug for DocumentMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentMetadata")
            .field("original_filename", &"[REDACTED]")
            .field("virtual_path", &"[REDACTED]")
            .field("mime_hint", &"[REDACTED]")
            .field("version", &self.version)
            .field("created_at", &self.created_at)
            .field("modified_at", &self.modified_at)
            .field("plaintext_size", &"[REDACTED]")
            .field("custom_attributes_count", &self.custom_attributes.len())
            .finish()
    }
}

/// AEAD-encrypted client-side document metadata header.
///
/// Plaintext filenames, folder paths, and MIME metadata are padded to fixed blocks and
/// encrypted client-side before leaving the trusted client execution context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMetadata {
    /// Version of the encrypted metadata binary schema ([`METADATA_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Opaque authenticated ciphertext bytes representing block-padded serialized metadata.
    pub ciphertext: Vec<u8>,
}

impl EncryptedMetadata {
    /// Validates, block-pads directly inside a page-isolated, core-dump-excluded
    /// [`SecretBuffer`] (`MemoryLockPolicy::NoLock`), and AEAD-encrypts `metadata` with a
    /// fresh CSPRNG nonce and domain-separated `context_aad` binding.
    pub fn seal(
        metadata: &DocumentMetadata,
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        context_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        metadata.validate()?;
        let padded = serialize_and_pad_metadata(metadata, BULK_PAYLOAD_LOCK_POLICY)?;
        let aad = build_metadata_aad(METADATA_SCHEMA_VERSION, context_aad);
        let ciphertext = encrypt_bytes(cipher_suite, key, &aad, padded.as_slice())?;
        if ciphertext.len() > MAX_ENCRYPTED_METADATA_LEN {
            return Err(CryptoError::InvalidMetadata(
                "encrypted metadata ciphertext exceeds maximum frame size".to_owned(),
            ));
        }
        Ok(Self {
            schema_version: METADATA_SCHEMA_VERSION,
            ciphertext,
        })
    }

    /// Authenticates, decrypts into a swap-pinned [`ZeroizingPlaintext`] ([`SecretBuffer`]),
    /// unpads, and validates the client-side [`DocumentMetadata`].
    pub fn open(
        &self,
        key: &PayloadKey,
        context_aad: &[u8],
    ) -> Result<DocumentMetadata, CryptoError> {
        if self.schema_version != METADATA_SCHEMA_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported encrypted metadata schema version {}",
                self.schema_version
            )));
        }
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_ENCRYPTED_METADATA_LEN {
            return Err(CryptoError::InvalidMetadata(
                "encrypted metadata ciphertext length outside permitted bounds".to_owned(),
            ));
        }
        let aad = build_metadata_aad(self.schema_version, context_aad);
        let decrypted = decrypt_bytes(key, &aad, &self.ciphertext)?;
        unpad_and_deserialize_metadata(decrypted.as_slice())
    }

    /// Re-encrypts this metadata manifest under a new key, cipher suite, and/or context AAD
    /// with a freshly generated CSPRNG nonce.
    pub fn rotate(
        &self,
        old_key: &PayloadKey,
        old_context_aad: &[u8],
        new_cipher: CipherSuite,
        new_key: &PayloadKey,
        new_context_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        let manifest = self.open(old_key, old_context_aad)?;
        Self::seal(&manifest, new_cipher, new_key, new_context_aad)
    }

    /// Serializes [`EncryptedMetadata`] into its wire framing:
    /// `[magic: "VMET"][schema_version: u16 BE][ciphertext_len: u32 BE][ciphertext]`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.ciphertext.len() > MAX_ENCRYPTED_METADATA_LEN {
            return Err(CryptoError::InvalidMetadata(
                "encrypted metadata ciphertext exceeds maximum frame size".to_owned(),
            ));
        }
        let ct_len = u32::try_from(self.ciphertext.len()).map_err(|_| {
            CryptoError::InvalidMetadata("encrypted metadata length overflows u32".to_owned())
        })?;
        let mut out = Vec::with_capacity(10 + self.ciphertext.len());
        out.extend_from_slice(&METADATA_MAGIC);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Parses [`EncryptedMetadata`] from its wire framing and ensures no trailing bytes remain.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (parsed, consumed) = Self::read_from_slice(bytes)?;
        if consumed != bytes.len() {
            return Err(CryptoError::MalformedStream(
                "unexpected trailing bytes after encrypted metadata frame".to_owned(),
            ));
        }
        Ok(parsed)
    }

    fn read_from_slice(bytes: &[u8]) -> Result<(Self, usize), CryptoError> {
        if bytes.len() < 4 {
            return Err(CryptoError::TruncatedStream);
        }
        if bytes[0..4] != METADATA_MAGIC {
            return Err(CryptoError::MalformedStream(
                "metadata magic mismatch (expected `VMET`)".to_owned(),
            ));
        }
        if bytes.len() < 10 {
            return Err(CryptoError::TruncatedStream);
        }

        let schema_version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if schema_version != METADATA_SCHEMA_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported encrypted metadata schema version {schema_version}"
            )));
        }

        let ct_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        let ct_len_usize = usize::try_from(ct_len).map_err(|_| {
            CryptoError::MalformedStream("metadata length overflows usize".to_owned())
        })?;
        if ct_len_usize == 0 || ct_len_usize > MAX_ENCRYPTED_METADATA_LEN {
            return Err(CryptoError::MalformedStream(format!(
                "invalid encrypted metadata ciphertext length {ct_len_usize}"
            )));
        }

        let total = 10 + ct_len_usize;
        if bytes.len() < total {
            return Err(CryptoError::TruncatedStream);
        }

        Ok((
            Self {
                schema_version,
                ciphertext: bytes[10..total].to_vec(),
            },
            total,
        ))
    }
}

/// Complete zero-knowledge storage object pairing an [`OpaqueBlobName`] with an atomic
/// binary payload (`application/octet-stream`) containing both the AEAD-encrypted metadata
/// header and the chunked AEAD-encrypted document stream.
///
/// Both the metadata header and the payload stream bind `blob_name` in their AAD so an
/// untrusted storage provider cannot swap blob names or splice headers across documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlob {
    /// Opaque storage identifier (`blob_<uuid-v4>` or `blob_<64-hex>`).
    pub blob_name: OpaqueBlobName,
    /// Self-contained encrypted wire bytes (`VBLB` header + [`EncryptedMetadata`] + AEAD stream).
    pub bytes: Vec<u8>,
}

impl SealedBlob {
    /// Seals `metadata` and `plaintext` into a [`SealedBlob`] with a freshly generated
    /// random `UUIDv4` [`OpaqueBlobName`].
    pub fn seal_random(
        metadata: &DocumentMetadata,
        plaintext: &[u8],
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::seal_with_name(
            OpaqueBlobName::random(),
            metadata,
            plaintext,
            cipher_suite,
            key,
            external_aad,
            DEFAULT_CHUNK_SIZE,
        )
    }

    /// Seals `metadata` and `plaintext` into a [`SealedBlob`] using a keyed-hash
    /// [`OpaqueBlobName`] derived from `(naming_key, metadata.virtual_path, metadata.version)`.
    pub fn seal_keyed(
        naming_key: &BlobNamingKey,
        metadata: &DocumentMetadata,
        plaintext: &[u8],
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        metadata.validate()?;
        let blob_name = OpaqueBlobName::derive_for_document(
            naming_key,
            &metadata.virtual_path,
            metadata.version,
        )?;
        Self::seal_with_name(
            blob_name,
            metadata,
            plaintext,
            cipher_suite,
            key,
            external_aad,
            DEFAULT_CHUNK_SIZE,
        )
    }

    /// Seals `metadata` and `plaintext` into a [`SealedBlob`] bound to an explicit
    /// [`OpaqueBlobName`] and `chunk_size`.
    pub fn seal_with_name(
        blob_name: OpaqueBlobName,
        metadata: &DocumentMetadata,
        plaintext: &[u8],
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        external_aad: &[u8],
        chunk_size: usize,
    ) -> Result<Self, CryptoError> {
        let mut bytes = Vec::new();
        seal_blob_stream(
            &blob_name,
            metadata,
            cipher_suite,
            key,
            external_aad,
            chunk_size,
            Cursor::new(plaintext),
            &mut bytes,
        )?;
        Ok(Self { blob_name, bytes })
    }

    /// Authenticates and decrypts ONLY the [`DocumentMetadata`] header from this blob
    /// without decrypting the document payload stream.
    pub fn open_metadata(
        &self,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<DocumentMetadata, CryptoError> {
        decrypt_sealed_blob_metadata(&self.blob_name, key, external_aad, Cursor::new(&self.bytes))
    }

    /// Authenticates and decrypts both the [`DocumentMetadata`] manifest and the
    /// page-isolated, core-dump-excluded [`ZeroizingPlaintext`] ([`SecretBuffer`]) payload
    /// bound to `self.blob_name` in a single `1.0x` allocation without staging plaintext
    /// in an unpinned `Vec<u8>`.
    pub fn open(
        &self,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<(DocumentMetadata, ZeroizingPlaintext), CryptoError> {
        let mut cursor = Cursor::new(&self.bytes);
        let (version, enc_meta, meta_digest) = read_sealed_blob_metadata_frame(&mut cursor)?;
        let meta_aad = build_sealed_blob_meta_aad(version, &self.blob_name, external_aad);
        let body_aad =
            build_sealed_blob_body_aad(version, &self.blob_name, &meta_digest, external_aad);

        let metadata = enc_meta.open(key, &meta_aad)?;
        let body_offset = usize::try_from(cursor.position()).map_err(|_| {
            CryptoError::MalformedStream("sealed blob body offset overflows usize".to_owned())
        })?;
        let body_slice = self
            .bytes
            .get(body_offset..)
            .ok_or(CryptoError::TruncatedStream)?;
        let payload = decrypt_slice_to_secret_buffer(key, &body_aad, body_slice)?;
        Ok((metadata, payload))
    }
}

/// Streams `metadata` and `reader` into an atomic `VBLB`-framed encrypted blob on `writer`,
/// binding `blob_name`, `external_aad`, and `SHA-256(meta_wire)` so neither blob names nor
/// cross-revision metadata/body frames can be swapped or spliced.
#[allow(clippy::too_many_arguments)]
pub fn seal_blob_stream<R: Read, W: Write>(
    blob_name: &OpaqueBlobName,
    metadata: &DocumentMetadata,
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    external_aad: &[u8],
    chunk_size: usize,
    reader: R,
    mut writer: W,
) -> Result<(), CryptoError> {
    let meta_aad = build_sealed_blob_meta_aad(SEALED_BLOB_VERSION, blob_name, external_aad);
    let enc_meta = EncryptedMetadata::seal(metadata, cipher_suite, key, &meta_aad)?;
    let meta_wire = enc_meta.to_bytes()?;
    let meta_wire_len = u32::try_from(meta_wire.len()).map_err(|_| {
        CryptoError::InvalidMetadata("encrypted metadata wire frame overflows u32".to_owned())
    })?;

    let meta_digest: [u8; 32] = Sha256::digest(&meta_wire).into();
    let body_aad =
        build_sealed_blob_body_aad(SEALED_BLOB_VERSION, blob_name, &meta_digest, external_aad);

    writer.write_all(&SEALED_BLOB_MAGIC)?;
    writer.write_all(&SEALED_BLOB_VERSION.to_be_bytes())?;
    writer.write_all(&meta_wire_len.to_be_bytes())?;
    writer.write_all(&meta_wire)?;

    encrypt_stream(
        cipher_suite,
        key,
        &body_aad,
        chunk_size,
        reader,
        &mut writer,
    )?;
    writer.flush()?;
    Ok(())
}

/// Reads and decrypts ONLY the [`EncryptedMetadata`] header from the start of a `VBLB`
/// blob stream without reading or decrypting the trailing document payload chunks.
pub fn decrypt_sealed_blob_metadata<R: Read>(
    blob_name: &OpaqueBlobName,
    key: &PayloadKey,
    external_aad: &[u8],
    mut reader: R,
) -> Result<DocumentMetadata, CryptoError> {
    let (version, enc_meta, _meta_digest) = read_sealed_blob_metadata_frame(&mut reader)?;
    let meta_aad = build_sealed_blob_meta_aad(version, blob_name, external_aad);
    enc_meta.open(key, &meta_aad)
}

/// Authenticates and decrypts an entire `VBLB` blob stream, returning the verified
/// [`DocumentMetadata`] manifest and streaming verified payload bytes into `writer`.
pub fn open_blob_stream<R: Read, W: Write>(
    blob_name: &OpaqueBlobName,
    key: &PayloadKey,
    external_aad: &[u8],
    mut reader: R,
    writer: W,
) -> Result<DocumentMetadata, CryptoError> {
    let (version, enc_meta, meta_digest) = read_sealed_blob_metadata_frame(&mut reader)?;
    let meta_aad = build_sealed_blob_meta_aad(version, blob_name, external_aad);
    let body_aad = build_sealed_blob_body_aad(version, blob_name, &meta_digest, external_aad);

    let metadata = enc_meta.open(key, &meta_aad)?;
    decrypt_stream(key, &body_aad, reader, writer)?;
    Ok(metadata)
}

fn read_sealed_blob_metadata_frame<R: Read>(
    reader: &mut R,
) -> Result<(u16, EncryptedMetadata, [u8; 32]), CryptoError> {
    let mut prefix = [0u8; 10];
    let magic_n = read_full_or_eof(reader, &mut prefix[0..4])?;
    if magic_n < 4 {
        return Err(CryptoError::TruncatedStream);
    }
    if prefix[0..4] != SEALED_BLOB_MAGIC {
        return Err(CryptoError::MalformedStream(
            "sealed blob magic mismatch (expected `VBLB`)".to_owned(),
        ));
    }
    let rem_n = read_full_or_eof(reader, &mut prefix[4..10])?;
    if rem_n < 6 {
        return Err(CryptoError::TruncatedStream);
    }

    let version = u16::from_be_bytes([prefix[4], prefix[5]]);
    if version != SEALED_BLOB_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported sealed blob version {version}"
        )));
    }

    let meta_wire_len = u32::from_be_bytes([prefix[6], prefix[7], prefix[8], prefix[9]]);
    let meta_len_usize = usize::try_from(meta_wire_len).map_err(|_| {
        CryptoError::MalformedStream("sealed blob metadata length overflows usize".to_owned())
    })?;
    if meta_len_usize == 0 || meta_len_usize > MAX_ENCRYPTED_METADATA_LEN + 10 {
        return Err(CryptoError::MalformedStream(format!(
            "invalid sealed blob metadata length {meta_len_usize}"
        )));
    }

    let mut meta_wire = vec![0u8; meta_len_usize];
    if read_full_or_eof(reader, &mut meta_wire)? < meta_len_usize {
        return Err(CryptoError::TruncatedStream);
    }

    let meta_digest: [u8; 32] = Sha256::digest(&meta_wire).into();
    let enc_meta = EncryptedMetadata::from_bytes(&meta_wire)?;
    Ok((version, enc_meta, meta_digest))
}

fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CryptoError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(CryptoError::from(err)),
        }
    }
    Ok(filled)
}

const INNER_MANIFEST_VERSION: u8 = 1;

fn write_slice_bytes(dst: &mut [u8], offset: &mut usize, bytes: &[u8]) -> Result<(), CryptoError> {
    let end = offset.checked_add(bytes.len()).ok_or_else(|| {
        CryptoError::InvalidMetadata("metadata serialization offset overflow".to_owned())
    })?;
    if end > dst.len() {
        return Err(CryptoError::InvalidMetadata(
            "metadata serialization buffer under-allocated".to_owned(),
        ));
    }
    dst[*offset..end].copy_from_slice(bytes);
    *offset = end;
    Ok(())
}

fn write_len_prefixed_str_to_slice(
    dst: &mut [u8],
    offset: &mut usize,
    value: &str,
) -> Result<(), CryptoError> {
    let len = u32::try_from(value.len()).map_err(|_| {
        CryptoError::InvalidMetadata("metadata string field exceeds u32 length".to_owned())
    })?;
    write_slice_bytes(dst, offset, &len.to_be_bytes())?;
    write_slice_bytes(dst, offset, value.as_bytes())
}

fn encoded_len_prefixed_str(value: &str) -> Result<usize, CryptoError> {
    let _ = u32::try_from(value.len()).map_err(|_| {
        CryptoError::InvalidMetadata("metadata string field exceeds u32 length".to_owned())
    })?;
    4usize.checked_add(value.len()).ok_or_else(|| {
        CryptoError::InvalidMetadata("metadata string field length overflow".to_owned())
    })
}

fn encoded_metadata_binary_len(metadata: &DocumentMetadata) -> Result<usize, CryptoError> {
    let mut total = 1usize; // INNER_MANIFEST_VERSION
    for field in [
        metadata.original_filename.as_str(),
        metadata.virtual_path.as_str(),
        metadata.mime_hint.as_str(),
    ] {
        total = total
            .checked_add(encoded_len_prefixed_str(field)?)
            .ok_or_else(|| {
                CryptoError::InvalidMetadata("serialized metadata length overflow".to_owned())
            })?;
    }
    // version (8) + created_at (8 + 4) + modified_at (8 + 4) + plaintext_size (1 or 9) + attr_count (4)
    let fixed_tail = 8
        + 12
        + 12
        + if metadata.plaintext_size.is_some() {
            9
        } else {
            1
        }
        + 4;
    total = total.checked_add(fixed_tail).ok_or_else(|| {
        CryptoError::InvalidMetadata("serialized metadata length overflow".to_owned())
    })?;

    let _ = u32::try_from(metadata.custom_attributes.len()).map_err(|_| {
        CryptoError::InvalidMetadata("custom_attributes count overflows u32".to_owned())
    })?;
    for (key, val) in &metadata.custom_attributes {
        let key_len = encoded_len_prefixed_str(key)?;
        let val_len = encoded_len_prefixed_str(val)?;
        total = total
            .checked_add(key_len)
            .and_then(|n| n.checked_add(val_len))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata("serialized metadata length overflow".to_owned())
            })?;
    }
    Ok(total)
}

fn read_exact_slice<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], CryptoError> {
    if cursor.len() < len {
        return Err(CryptoError::MalformedStream(
            "truncated binary metadata field".to_owned(),
        ));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn read_u32_be(cursor: &mut &[u8]) -> Result<u32, CryptoError> {
    let b = read_exact_slice(cursor, 4)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_be(cursor: &mut &[u8]) -> Result<u64, CryptoError> {
    let b = read_exact_slice(cursor, 8)?;
    Ok(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_i64_be(cursor: &mut &[u8]) -> Result<i64, CryptoError> {
    let b = read_exact_slice(cursor, 8)?;
    Ok(i64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_len_prefixed_string(cursor: &mut &[u8]) -> Result<String, CryptoError> {
    let len_u32 = read_u32_be(cursor)?;
    let len = usize::try_from(len_u32).map_err(|_| {
        CryptoError::MalformedStream("metadata string length overflows usize".to_owned())
    })?;
    let raw = read_exact_slice(cursor, len)?;
    let s = core::str::from_utf8(raw)
        .map_err(|err| CryptoError::InvalidMetadata(format!("invalid UTF-8 in metadata: {err}")))?;
    Ok(s.to_owned())
}

fn read_timestamp_utc(cursor: &mut &[u8]) -> Result<DateTime<Utc>, CryptoError> {
    let secs = read_i64_be(cursor)?;
    let nanos = read_u32_be(cursor)?;
    DateTime::from_timestamp(secs, nanos).ok_or_else(|| {
        CryptoError::InvalidMetadata(format!("out-of-range UTC timestamp ({secs}s, {nanos}ns)"))
    })
}

fn decode_metadata_binary(mut cursor: &[u8]) -> Result<DocumentMetadata, CryptoError> {
    let ver = read_exact_slice(&mut cursor, 1)?[0];
    if ver != INNER_MANIFEST_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported inner metadata manifest encoding v{ver}"
        )));
    }

    // Populate directly inside a `DocumentMetadata` so its `Drop` implementation scrubs
    // any already-decoded strings if a subsequent field or validation step returns `Err`.
    let mut manifest = DocumentMetadata {
        original_filename: String::new(),
        virtual_path: String::new(),
        mime_hint: String::new(),
        version: 0,
        created_at: DateTime::UNIX_EPOCH,
        modified_at: DateTime::UNIX_EPOCH,
        plaintext_size: None,
        custom_attributes: BTreeMap::new(),
    };

    manifest.original_filename = read_len_prefixed_string(&mut cursor)?;
    manifest.virtual_path = read_len_prefixed_string(&mut cursor)?;
    manifest.mime_hint = read_len_prefixed_string(&mut cursor)?;
    manifest.version = read_u64_be(&mut cursor)?;
    manifest.created_at = read_timestamp_utc(&mut cursor)?;
    manifest.modified_at = read_timestamp_utc(&mut cursor)?;

    manifest.plaintext_size = match read_exact_slice(&mut cursor, 1)?[0] {
        0 => None,
        1 => Some(read_u64_be(&mut cursor)?),
        flag => {
            return Err(CryptoError::MalformedStream(format!(
                "invalid metadata plaintext_size presence flag 0x{flag:02x}"
            )));
        }
    };

    let attr_count = read_u32_be(&mut cursor)?;
    for _ in 0..attr_count {
        let mut key = Zeroizing::new(read_len_prefixed_string(&mut cursor)?);
        let val = read_len_prefixed_string(&mut cursor)?;
        let owned_key = core::mem::take(&mut *key);
        if let Some(mut previous) = manifest.custom_attributes.insert(owned_key, val) {
            previous.zeroize();
            return Err(CryptoError::MalformedStream(
                "duplicate custom attribute key in metadata manifest".to_owned(),
            ));
        }
    }

    if !cursor.is_empty() {
        return Err(CryptoError::MalformedStream(
            "unexpected trailing bytes inside binary metadata manifest".to_owned(),
        ));
    }

    manifest.validate()?;
    Ok(manifest)
}

fn serialize_and_pad_metadata(
    metadata: &DocumentMetadata,
    policy: MemoryLockPolicy,
) -> Result<ZeroizingPlaintext, CryptoError> {
    let raw_len = encoded_metadata_binary_len(metadata)?;
    let payload_len_u32 = u32::try_from(raw_len)
        .map_err(|_| CryptoError::InvalidMetadata("serialized metadata exceeds u32".to_owned()))?;

    let unpadded_len = 4usize.checked_add(raw_len).ok_or_else(|| {
        CryptoError::InvalidMetadata("serialized metadata length overflow".to_owned())
    })?;
    let padded_len = unpadded_len
        .div_ceil(METADATA_PADDING_BLOCK)
        .checked_mul(METADATA_PADDING_BLOCK)
        .ok_or_else(|| {
            CryptoError::InvalidMetadata("padded metadata length overflow".to_owned())
        })?;
    if padded_len > MAX_ENCRYPTED_METADATA_LEN {
        return Err(CryptoError::InvalidMetadata(
            "padded metadata manifest exceeds maximum frame size".to_owned(),
        ));
    }

    // Encode directly into one page-pinned, zero-initialized SecretBuffer (zero Vec reallocations).
    let mut padded = SecretBuffer::zeroed(padded_len, policy)?;
    let dst = padded.as_mut_slice();
    let mut offset = 0usize;

    write_slice_bytes(dst, &mut offset, &payload_len_u32.to_be_bytes())?;
    write_slice_bytes(dst, &mut offset, &[INNER_MANIFEST_VERSION])?;
    write_len_prefixed_str_to_slice(dst, &mut offset, &metadata.original_filename)?;
    write_len_prefixed_str_to_slice(dst, &mut offset, &metadata.virtual_path)?;
    write_len_prefixed_str_to_slice(dst, &mut offset, &metadata.mime_hint)?;
    write_slice_bytes(dst, &mut offset, &metadata.version.to_be_bytes())?;
    write_slice_bytes(
        dst,
        &mut offset,
        &metadata.created_at.timestamp().to_be_bytes(),
    )?;
    write_slice_bytes(
        dst,
        &mut offset,
        &metadata.created_at.timestamp_subsec_nanos().to_be_bytes(),
    )?;
    write_slice_bytes(
        dst,
        &mut offset,
        &metadata.modified_at.timestamp().to_be_bytes(),
    )?;
    write_slice_bytes(
        dst,
        &mut offset,
        &metadata.modified_at.timestamp_subsec_nanos().to_be_bytes(),
    )?;

    match metadata.plaintext_size {
        None => write_slice_bytes(dst, &mut offset, &[0])?,
        Some(size) => {
            write_slice_bytes(dst, &mut offset, &[1])?;
            write_slice_bytes(dst, &mut offset, &size.to_be_bytes())?;
        }
    }

    let attr_count = u32::try_from(metadata.custom_attributes.len()).map_err(|_| {
        CryptoError::InvalidMetadata("custom_attributes count overflows u32".to_owned())
    })?;
    write_slice_bytes(dst, &mut offset, &attr_count.to_be_bytes())?;
    for (key, val) in &metadata.custom_attributes {
        write_len_prefixed_str_to_slice(dst, &mut offset, key)?;
        write_len_prefixed_str_to_slice(dst, &mut offset, val)?;
    }

    debug_assert_eq!(offset, unpadded_len);
    Ok(padded)
}

fn unpad_and_deserialize_metadata(padded: &[u8]) -> Result<DocumentMetadata, CryptoError> {
    if padded.len() < METADATA_PADDING_BLOCK || padded.len() % METADATA_PADDING_BLOCK != 0 {
        return Err(CryptoError::MalformedStream(
            "decrypted metadata payload failed block-alignment invariant".to_owned(),
        ));
    }

    let payload_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]);
    let payload_len_usize = usize::try_from(payload_len).map_err(|_| {
        CryptoError::MalformedStream("decrypted metadata length overflows usize".to_owned())
    })?;
    let end = 4usize
        .checked_add(payload_len_usize)
        .ok_or_else(|| CryptoError::MalformedStream("metadata length overflow".to_owned()))?;
    if end > padded.len() {
        return Err(CryptoError::MalformedStream(
            "decrypted metadata length prefix exceeds padded buffer".to_owned(),
        ));
    }

    // Verify all padding bytes are strictly zero across the remainder.
    let mut non_zero_acc = 0u8;
    for &byte in &padded[end..] {
        non_zero_acc |= byte;
    }
    if non_zero_acc != 0 {
        return Err(CryptoError::MalformedStream(
            "non-zero byte found in metadata block padding".to_owned(),
        ));
    }

    decode_metadata_binary(&padded[4..end])
}

fn build_metadata_aad(schema_version: u16, context_aad: &[u8]) -> Vec<u8> {
    let ctx_len = u64::try_from(context_aad.len()).unwrap_or(u64::MAX);
    let mut aad = Vec::with_capacity(METADATA_AAD_DOMAIN.len() + 2 + 8 + context_aad.len());
    aad.extend_from_slice(METADATA_AAD_DOMAIN);
    aad.extend_from_slice(&schema_version.to_be_bytes());
    aad.extend_from_slice(&ctx_len.to_be_bytes());
    aad.extend_from_slice(context_aad);
    aad
}

fn build_sealed_blob_meta_aad(
    blob_version: u16,
    blob_name: &OpaqueBlobName,
    external_aad: &[u8],
) -> Vec<u8> {
    let name_bytes = blob_name.as_str().as_bytes();
    let name_len = u64::try_from(name_bytes.len()).unwrap_or(u64::MAX);
    let ext_len = u64::try_from(external_aad.len()).unwrap_or(u64::MAX);

    let mut aad = Vec::with_capacity(
        SEALED_BLOB_META_DOMAIN.len() + 2 + 8 + name_bytes.len() + 8 + external_aad.len(),
    );
    aad.extend_from_slice(SEALED_BLOB_META_DOMAIN);
    aad.extend_from_slice(&blob_version.to_be_bytes());
    aad.extend_from_slice(&name_len.to_be_bytes());
    aad.extend_from_slice(name_bytes);
    aad.extend_from_slice(&ext_len.to_be_bytes());
    aad.extend_from_slice(external_aad);
    aad
}

fn build_sealed_blob_body_aad(
    blob_version: u16,
    blob_name: &OpaqueBlobName,
    meta_wire_sha256: &[u8; 32],
    external_aad: &[u8],
) -> Vec<u8> {
    let name_bytes = blob_name.as_str().as_bytes();
    let name_len = u64::try_from(name_bytes.len()).unwrap_or(u64::MAX);
    let ext_len = u64::try_from(external_aad.len()).unwrap_or(u64::MAX);

    let mut aad = Vec::with_capacity(
        SEALED_BLOB_BODY_DOMAIN.len() + 2 + 8 + name_bytes.len() + 32 + 8 + external_aad.len(),
    );
    aad.extend_from_slice(SEALED_BLOB_BODY_DOMAIN);
    aad.extend_from_slice(&blob_version.to_be_bytes());
    aad.extend_from_slice(&name_len.to_be_bytes());
    aad.extend_from_slice(name_bytes);
    aad.extend_from_slice(meta_wire_sha256);
    aad.extend_from_slice(&ext_len.to_be_bytes());
    aad.extend_from_slice(external_aad);
    aad
}

fn validate_filename(filename: &str) -> Result<(), CryptoError> {
    if filename.is_empty() || filename == "." || filename == ".." {
        return Err(CryptoError::InvalidMetadata(
            "original_filename must be non-empty and not `.` or `..`".to_owned(),
        ));
    }
    if filename
        .chars()
        .any(|ch| ch == '\0' || ch == '/' || ch == '\\')
    {
        return Err(CryptoError::InvalidMetadata(
            "original_filename must not contain path separators or NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

fn validate_virtual_path(path: &str) -> Result<(), CryptoError> {
    if !path.starts_with('/') || path.len() < 2 {
        return Err(CryptoError::InvalidMetadata(
            "virtual_path must start with `/` and include a document name".to_owned(),
        ));
    }
    if path.ends_with('/') || path.contains('\0') || path.contains('\\') {
        return Err(CryptoError::InvalidMetadata(
            "virtual_path must not contain backslashes, NUL bytes, or trailing `/`".to_owned(),
        ));
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CryptoError::InvalidMetadata(
                "virtual_path must not contain empty, `.`, or `..` segments".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_mime_hint(mime: &str) -> Result<(), CryptoError> {
    if mime.is_empty()
        || mime
            .bytes()
            .any(|b| b <= 0x1F || b == 0x7F || b.is_ascii_whitespace())
    {
        return Err(CryptoError::InvalidMetadata(
            "mime_hint must be a non-empty token without control characters or whitespace"
                .to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use proptest::prelude::*;

    use super::*;

    fn sample_metadata() -> DocumentMetadata {
        let created = Utc.with_ymd_and_hms(2026, 12, 3, 12, 0, 0).unwrap();
        let modified = Utc.with_ymd_and_hms(2026, 12, 3, 14, 30, 0).unwrap();
        let mut meta = DocumentMetadata::new(
            "Project_Titan_M&A_TermSheet_FINAL.docx",
            "/Executive/Board/2026-Q4/Project_Titan_M&A_TermSheet_FINAL.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            3,
            created,
            modified,
        )
        .unwrap();
        meta.plaintext_size = Some(248_912);
        meta.custom_attributes.insert(
            "classification".to_owned(),
            "strictly-confidential".to_owned(),
        );
        meta
    }

    fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn opaque_blob_names_are_valid_and_reject_extensions_paths_and_words() {
        let rand_a = OpaqueBlobName::random();
        let rand_b = OpaqueBlobName::random();
        assert_ne!(rand_a, rand_b);
        assert_eq!(OpaqueBlobName::parse(rand_a.as_str()).unwrap(), rand_a);
        assert!(!rand_a.as_str().contains('.'));
        assert!(!rand_a.as_str().contains('/'));

        let naming_key = BlobNamingKey::generate().unwrap();
        let derived_v1 =
            OpaqueBlobName::derive_for_document(&naming_key, "/Finance/2026/Budget.xlsx", 1)
                .unwrap();
        let derived_v1_again =
            OpaqueBlobName::derive_for_document(&naming_key, "/Finance/2026/Budget.xlsx", 1)
                .unwrap();
        let derived_v2 =
            OpaqueBlobName::derive_for_document(&naming_key, "/Finance/2026/Budget.xlsx", 2)
                .unwrap();
        let sibling =
            OpaqueBlobName::derive_for_document(&naming_key, "/Finance/2026/Forecast.xlsx", 1)
                .unwrap();

        assert_eq!(derived_v1, derived_v1_again);
        assert_ne!(derived_v1, derived_v2);
        assert_ne!(derived_v1, sibling);
        assert_eq!(
            OpaqueBlobName::parse(derived_v1.as_str()).unwrap(),
            derived_v1
        );

        // Sibling files in `/Finance/2026/` must NOT share directory prefixes beyond `blob_`.
        let suffix_a = &derived_v1.as_str()[OPAQUE_BLOB_PREFIX.len()..];
        let suffix_b = &sibling.as_str()[OPAQUE_BLOB_PREFIX.len()..];
        assert_ne!(&suffix_a[..8], &suffix_b[..8]);

        // Plaintext filenames, extensions, path traversal, and short human tokens must be rejected.
        for forbidden in [
            "",
            "Budget.xlsx",
            "blob_Budget.xlsx",
            "blob_budget_xlsx",
            "blob_../etc/passwd",
            "/Finance/blob_0123456789abcdef",
            "blob_UPPERCASE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF01234567",
        ] {
            assert!(
                OpaqueBlobName::parse(forbidden).is_err(),
                "expected `{forbidden}` to be rejected by OpaqueBlobName::parse"
            );
        }
    }

    #[test]
    fn encrypted_metadata_round_trips_pads_length_and_redacts_debug() {
        let key = PayloadKey::generate().unwrap();
        let aad = b"resource:res_01JVEIL";
        let meta = sample_metadata();

        // Ensure Debug output of DocumentMetadata never leaks filenames, paths, or MIME hints.
        let debug_repr = format!("{meta:?}");
        assert!(!debug_repr.contains("Project_Titan"));
        assert!(!debug_repr.contains("Executive"));
        assert!(!debug_repr.contains("openxmlformats"));
        assert!(debug_repr.contains("REDACTED"));

        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let sealed = EncryptedMetadata::seal(&meta, suite, &key, aad).unwrap();
            assert_eq!(sealed.schema_version, METADATA_SCHEMA_VERSION);

            let wire = sealed.to_bytes().unwrap();
            let parsed = EncryptedMetadata::from_bytes(&wire).unwrap();
            assert_eq!(parsed, sealed);

            let opened = parsed.open(&key, aad).unwrap();
            assert_eq!(opened, meta);
            assert_eq!(
                opened.content_type(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            );
        }

        // Verify block padding hides short vs medium filename lengths within the same 256B bucket.
        let short_meta =
            DocumentMetadata::from_virtual_path("/a/b.txt", "text/plain", Some(5)).unwrap();
        let med_meta = DocumentMetadata::from_virtual_path(
            "/engineering/designs/architecture_overview_v2.txt",
            "text/plain",
            Some(5),
        )
        .unwrap();
        let short_ct =
            EncryptedMetadata::seal(&short_meta, CipherSuite::Aes256Gcm, &key, aad).unwrap();
        let med_ct = EncryptedMetadata::seal(&med_meta, CipherSuite::Aes256Gcm, &key, aad).unwrap();
        assert_eq!(short_ct.ciphertext.len(), med_ct.ciphertext.len());
    }

    #[test]
    fn persisted_sealed_blob_reveals_zero_metadata_or_plaintext_and_prevents_swaps() {
        let naming_key = BlobNamingKey::generate().unwrap();
        let key = PayloadKey::generate().unwrap();
        let aad = b"workspace:ws_enterprise_01";
        let meta = sample_metadata();
        let body = b"TOP SECRET MERGER VALUATION: $4.2B ACQUISITION TARGET ACME CORP";

        let blob =
            SealedBlob::seal_keyed(&naming_key, &meta, body, CipherSuite::Aes256Gcm, &key, aad)
                .unwrap();

        // Zero-leakage assertions across BOTH persisted blob identifier and persisted wire bytes!
        let name_str = blob.blob_name.as_str();
        for secret_token in [
            "Project_Titan",
            "TermSheet",
            "FINAL",
            ".docx",
            "docx",
            "Executive",
            "Board",
            "2026-Q4",
            "openxmlformats",
            "wordprocessingml",
            "strictly-confidential",
            "ACQUISITION TARGET",
            "ACME CORP",
        ] {
            assert!(
                !name_str
                    .to_ascii_lowercase()
                    .contains(&secret_token.to_ascii_lowercase()),
                "blob identifier `{name_str}` leaked `{secret_token}`"
            );
            assert!(
                !contains_subsequence(&blob.bytes, secret_token.as_bytes()),
                "persisted blob bytes leaked `{secret_token}`"
            );
        }

        // Verify metadata-only inspection works without decrypting the payload stream.
        let header_only = blob.open_metadata(&key, aad).unwrap();
        assert_eq!(header_only, meta);

        // Verify full open recovers both metadata and payload.
        let (opened_meta, opened_body) = blob.open(&key, aad).unwrap();
        assert_eq!(opened_meta, meta);
        assert_eq!(opened_body.as_slice(), body);

        // Swapping the blob onto a different OpaqueBlobName on storage must fail AEAD verification.
        let swapped = SealedBlob {
            blob_name: OpaqueBlobName::random(),
            bytes: blob.bytes.clone(),
        };
        assert_eq!(
            swapped.open_metadata(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            swapped.open(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong key or wrong workspace AAD must fail AEAD verification.
        let wrong_key = PayloadKey::generate().unwrap();
        assert_eq!(
            blob.open(&wrong_key, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            blob.open(&key, b"workspace:ws_other"),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn metadata_rotation_and_validation_reject_invalid_inputs() {
        let old_key = PayloadKey::generate().unwrap();
        let new_key = PayloadKey::generate().unwrap();
        let mut meta = sample_metadata();

        let sealed_v1 =
            EncryptedMetadata::seal(&meta, CipherSuite::Aes256Gcm, &old_key, b"v1").unwrap();
        let sealed_v2 = sealed_v1
            .rotate(
                &old_key,
                b"v1",
                CipherSuite::ChaCha20Poly1305,
                &new_key,
                b"v2",
            )
            .unwrap();

        assert!(sealed_v2.open(&old_key, b"v2").is_err());
        assert_eq!(sealed_v2.open(&new_key, b"v2").unwrap(), meta);

        let later = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
        meta.record_revision(later, Some(300_000)).unwrap();
        assert_eq!(meta.version, 4);
        assert_eq!(meta.plaintext_size, Some(300_000));

        // Reject path traversal in virtual_path and separators in original_filename.
        let now = Utc::now();
        assert!(DocumentMetadata::new("a/b.txt", "/a/b.txt", "text/plain", 1, now, now).is_err());
        assert!(DocumentMetadata::new("b.txt", "/a/../b.txt", "text/plain", 1, now, now).is_err());
        assert!(
            DocumentMetadata::new("b.txt", "relative/b.txt", "text/plain", 1, now, now).is_err()
        );
        assert!(DocumentMetadata::new("b.txt", "/a/b.txt", "text/plain", 0, now, now).is_err());
    }

    #[test]
    fn sealed_blob_rejects_same_name_cross_revision_metadata_body_splice() {
        fn split_blob(bytes: &[u8]) -> (&[u8], &[u8]) {
            let meta_len =
                usize::try_from(u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]))
                    .unwrap();
            bytes.split_at(10 + meta_len)
        }

        let blob_name = OpaqueBlobName::random();
        let key = PayloadKey::generate().unwrap();
        let aad = b"workspace:ws_splice_guard";

        let meta_v1 = sample_metadata();
        let mut meta_v2 = meta_v1.clone();
        let later = Utc.with_ymd_and_hms(2026, 12, 4, 8, 0, 0).unwrap();
        meta_v2.record_revision(later, Some(512)).unwrap();

        let blob_v1 = SealedBlob::seal_with_name(
            blob_name.clone(),
            &meta_v1,
            b"revision-1-body-bytes",
            CipherSuite::Aes256Gcm,
            &key,
            aad,
            64,
        )
        .unwrap();
        let blob_v2 = SealedBlob::seal_with_name(
            blob_name.clone(),
            &meta_v2,
            b"revision-2-updated-body-bytes",
            CipherSuite::Aes256Gcm,
            &key,
            aad,
            64,
        )
        .unwrap();

        let (hdr_meta_v1, body_v1) = split_blob(&blob_v1.bytes);
        let (hdr_meta_v2, body_v2) = split_blob(&blob_v2.bytes);

        // Splicing revision-1 metadata onto revision-2 body under the same blob_name must fail.
        let mut spliced_1_2 = Vec::new();
        spliced_1_2.extend_from_slice(hdr_meta_v1);
        spliced_1_2.extend_from_slice(body_v2);
        let forged_1_2 = SealedBlob {
            blob_name: blob_name.clone(),
            bytes: spliced_1_2,
        };
        assert_eq!(forged_1_2.open_metadata(&key, aad).unwrap(), meta_v1);
        assert_eq!(
            forged_1_2.open(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // Splicing revision-2 metadata onto revision-1 body must also fail.
        let mut spliced_2_1 = Vec::new();
        spliced_2_1.extend_from_slice(hdr_meta_v2);
        spliced_2_1.extend_from_slice(body_v1);
        let forged_2_1 = SealedBlob {
            blob_name: blob_name.clone(),
            bytes: spliced_2_1,
        };
        assert_eq!(forged_2_1.open_metadata(&key, aad).unwrap(), meta_v2);
        assert_eq!(
            forged_2_1.open(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // Even re-saving identical metadata with a rotated nonce binds its distinct meta_wire digest.
        let blob_v1_resaved = SealedBlob::seal_with_name(
            blob_name.clone(),
            &meta_v1,
            b"revision-1-resaved-body",
            CipherSuite::Aes256Gcm,
            &key,
            aad,
            64,
        )
        .unwrap();
        let (_, body_v1_resaved) = split_blob(&blob_v1_resaved.bytes);
        let mut spliced_same_meta = Vec::new();
        spliced_same_meta.extend_from_slice(hdr_meta_v1);
        spliced_same_meta.extend_from_slice(body_v1_resaved);
        let forged_same_meta = SealedBlob {
            blob_name,
            bytes: spliced_same_meta,
        };
        assert_eq!(
            forged_same_meta.open(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn document_metadata_zeroize_scrubs_owned_fields_and_btree_keys() {
        let mut meta = sample_metadata();
        meta.custom_attributes
            .insert("owner".to_owned(), "alice@veil.internal".to_owned());
        meta.zeroize();

        assert_eq!(meta.original_filename, "");
        assert_eq!(meta.virtual_path, "");
        assert_eq!(meta.mime_hint, "");
        assert_eq!(meta.version, 0);
        assert_eq!(meta.plaintext_size, None);
        assert!(meta.custom_attributes.is_empty());
    }

    #[test]
    fn oversized_metadata_rejected_consistently_across_seal_open_and_to_bytes() {
        let key = PayloadKey::generate().unwrap();
        let mut oversized_meta = sample_metadata();
        oversized_meta.custom_attributes.insert(
            "huge_blob".to_owned(),
            "x".repeat(MAX_ENCRYPTED_METADATA_LEN + 1024),
        );

        assert!(matches!(
            EncryptedMetadata::seal(&oversized_meta, CipherSuite::Aes256Gcm, &key, b"aad"),
            Err(CryptoError::InvalidMetadata(_))
        ));

        let unserializable = EncryptedMetadata {
            schema_version: METADATA_SCHEMA_VERSION,
            ciphertext: vec![0u8; MAX_ENCRYPTED_METADATA_LEN + 1],
        };
        assert!(matches!(
            unserializable.to_bytes(),
            Err(CryptoError::InvalidMetadata(_))
        ));
        assert!(matches!(
            unserializable.open(&key, b"aad"),
            Err(CryptoError::InvalidMetadata(_))
        ));

        let empty_ct = EncryptedMetadata {
            schema_version: METADATA_SCHEMA_VERSION,
            ciphertext: Vec::new(),
        };
        assert!(matches!(
            empty_ct.open(&key, b"aad"),
            Err(CryptoError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn blob_naming_key_and_document_metadata_integrate_with_purge_registry() {
        use crate::memory::{PurgeReason, PurgeRegistry};

        let registry = PurgeRegistry::new();
        let naming_key = BlobNamingKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
        let payload_key = PayloadKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
        let meta = sample_metadata();
        let body = b"pinned-sealed-blob-document-body-contents";

        let sealed = SealedBlob::seal_keyed(
            &naming_key,
            &meta,
            body,
            CipherSuite::ChaCha20Poly1305,
            &payload_key,
            b"ws:pinned",
        )
        .unwrap();
        let (opened_meta, opened_body) = sealed.open(&payload_key, b"ws:pinned").unwrap();
        assert_eq!(opened_meta, meta);
        assert_eq!(opened_body.as_slice(), body);
        assert_eq!(opened_body.policy(), MemoryLockPolicy::NoLock);
        assert!(!opened_body.is_locked());

        let naming_handle = registry.register_secret(naming_key);
        let meta_handle = registry.register_secret(opened_meta);
        let body_handle = registry.register_secret(opened_body);

        let report = registry.on_document_transition();
        assert_eq!(report.reason, PurgeReason::DocumentTransition);
        assert_eq!(report.purged_targets, 3);
        assert!(naming_handle.is_purged());
        assert!(meta_handle.is_purged());
        assert!(body_handle.is_purged());

        naming_handle.with_lock(|nk| {
            assert_eq!(nk.try_as_bytes(), Err(CryptoError::SecretPurged));
            assert_eq!(
                OpaqueBlobName::derive_for_document(nk, "/Finance/2026/Budget.xlsx", 1),
                Err(CryptoError::SecretPurged)
            );
        });
        meta_handle.with_lock(|m| {
            assert!(m.is_purged());
            assert_eq!(m.original_filename, "");
            assert!(m.custom_attributes.is_empty());
        });
        body_handle.with_lock(|b| {
            assert_eq!(b.try_as_slice(), Err(CryptoError::SecretPurged));
        });
    }

    proptest! {
        #[test]
        fn prop_metadata_and_blob_zero_leakage_and_roundtrip(
            dir_seg in "[a-zA-Z0-9_-]{4,16}",
            stem in "[a-zA-Z0-9_-]{5,20}",
            ext in prop_oneof![Just("pdf"), Just("docx"), Just("xlsx"), Just("png"), Just("pptx")],
            version in 1u64..10_000,
            payload in proptest::collection::vec(any::<u8>(), 0..512),
            use_chacha in any::<bool>(),
        ) {
            let suite = if use_chacha {
                CipherSuite::ChaCha20Poly1305
            } else {
                CipherSuite::Aes256Gcm
            };
            let filename = format!("{stem}.{ext}");
            let virtual_path = format!("/{dir_seg}/{filename}");
            let now = Utc::now();
            let meta = DocumentMetadata::new(
                &filename,
                &virtual_path,
                "application/octet-stream",
                version,
                now,
                now,
            ).unwrap();

            let naming_key = BlobNamingKey::generate().unwrap();
            let payload_key = PayloadKey::generate().unwrap();
            let aad = b"prop-aad";

            let sealed = SealedBlob::seal_keyed(
                &naming_key,
                &meta,
                &payload,
                suite,
                &payload_key,
                aad,
            ).unwrap();

            // Opaque blob name must never contain `.`, `/`, or the stem/dir_seg.
            prop_assert!(!sealed.blob_name.as_str().contains('.'));
            prop_assert!(!sealed.blob_name.as_str().contains('/'));
            prop_assert!(!contains_subsequence(&sealed.bytes, virtual_path.as_bytes()));
            prop_assert!(!contains_subsequence(&sealed.bytes, filename.as_bytes()));

            let (recovered_meta, recovered_payload) = sealed.open(&payload_key, aad).unwrap();
            prop_assert_eq!(recovered_meta, meta);
            prop_assert_eq!(recovered_payload.as_slice(), payload.as_slice());
        }
    }
}
