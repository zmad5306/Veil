//! Zero-knowledge encrypted document metadata, workspace manifests, and opaque naming schema.
//!
//! Implements Story #5 & Story #62 (HLR §1, §2, §4):
//! - [`WorkspaceId`]: random (`UUIDv4`) and keyed-hash (HKDF-SHA256) opaque workspace
//!   identifiers (`ws_<uuid-v4>` or `ws_<64-lowercase-hex>`) leaking zero plaintext
//!   workspace names.
//! - [`OpaqueBlobName`] & [`BlobNamingKey`]: random (`UUIDv4`) and keyed-hash (HKDF-SHA256)
//!   opaque storage identifiers with zero leakage of original filenames, extensions, or
//!   directory hierarchies.
//! - [`DocumentMetadata`] & [`EncryptedMetadata`]: client-side document manifest (original
//!   filename, normalized virtual path, MIME/content-type hint, monotonic version, UTC
//!   timestamps, optional plaintext size, and custom attributes) padded to fixed blocks directly
//!   inside page-isolated, core-dump-excluded [`SecretBuffer`] pages and sealed with AEAD binding
//!   [`WorkspaceId`] into domain-separated AAD.
//! - [`WorkspaceManifest`] & [`EncryptedWorkspaceManifest`]: client-side workspace catalog
//!   manifest padded directly inside page-isolated [`SecretBuffer`] pages and sealed with AEAD
//!   binding [`WorkspaceId`] into AAD to prevent cross-workspace substitution.
//! - [`SealedBlob`]: atomic persisted storage envelope binding [`WorkspaceId`],
//!   [`OpaqueBlobName`], [`EncryptedMetadata`], and a streaming AEAD payload into a single
//!   opaque `application/octet-stream` object stored at `<workspace-id>/<blob-id>` whose
//!   decrypted body lives strictly in page-isolated [`ZeroizingPlaintext`] ([`SecretBuffer`])
//!   memory.

use core::fmt;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};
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
    BULK_PAYLOAD_LOCK_POLICY, CipherSuite, DEFAULT_CHUNK_SIZE, KEY_LEN, NONCE_LEN, PayloadKey,
    TAG_LEN, ZeroizingPlaintext, decrypt_bytes, decrypt_slice_to_secret_buffer, decrypt_stream,
    encrypt_bytes, encrypt_stream,
};
use crate::envelope::{MAX_WORKSPACE_KEY_CHAIN_LINKS, WrappedWorkspaceKeyLink};
use crate::memory::{MemoryLockPolicy, Purgeable, SecretBuffer};

/// Current binary schema version for [`EncryptedMetadata`].
pub const METADATA_SCHEMA_VERSION: u16 = 1;

/// 4-byte wire magic prefix for standalone [`EncryptedMetadata`] headers.
pub const METADATA_MAGIC: [u8; 4] = *b"VMET";

/// Current binary schema version for [`EncryptedWorkspaceManifest`].
pub const WORKSPACE_MANIFEST_SCHEMA_VERSION: u16 = 1;

/// 4-byte wire magic prefix for standalone [`EncryptedWorkspaceManifest`] frames.
pub const WORKSPACE_MANIFEST_MAGIC: [u8; 4] = *b"VWSM";

/// 4-byte wire magic prefix for combined [`SealedBlob`] objects.
pub const SEALED_BLOB_MAGIC: [u8; 4] = *b"VBLB";

/// Current wire format version for [`SealedBlob`] objects.
pub const SEALED_BLOB_VERSION: u16 = 1;

/// Custom-attribute key prefix mapping a canonical virtual path to an opaque server resource ID.
pub const MANIFEST_RESOURCE_ATTR_PREFIX: &str = "res:";

/// Custom-attribute key prefix mapping an opaque server resource ID to comma-separated collaborator IDs.
pub const MANIFEST_SHARES_ATTR_PREFIX: &str = "shares:";

/// Mandatory prefix on every [`WorkspaceId`].
pub const OPAQUE_WORKSPACE_PREFIX: &str = "ws_";

/// Maximum byte length of an opaque [`WorkspaceId`] (matches `veil-storage` `MAX_WORKSPACE_ID_LEN`).
pub const MAX_OPAQUE_WORKSPACE_ID_LEN: usize = 128;

/// Mandatory prefix on every [`OpaqueBlobName`].
pub const OPAQUE_BLOB_PREFIX: &str = "blob_";

/// Maximum byte length of an [`OpaqueBlobName`] (matches `veil-storage` `MAX_BLOB_ID_LEN`).
pub const MAX_OPAQUE_BLOB_NAME_LEN: usize = 128;

/// Maximum UTF-8 byte length of a normalized document `virtual_path`.
pub const MAX_VIRTUAL_PATH_BYTES: usize = 4096;

/// Maximum number of `/`-separated segments in a document `virtual_path`.
pub const MAX_VIRTUAL_PATH_SEGMENTS: usize = 64;

/// Maximum UTF-8 byte length of any single segment in a `virtual_path`.
pub const MAX_VIRTUAL_PATH_SEGMENT_BYTES: usize = 255;

/// Maximum UTF-8 byte length of `DocumentMetadata::original_filename`.
pub const MAX_ORIGINAL_FILENAME_BYTES: usize = 255;

/// Maximum number of document entries permitted in a single [`WorkspaceManifest`].
pub const MAX_WORKSPACE_MANIFEST_ENTRIES: usize = 10_000;

/// Maximum number of explicit folder paths permitted in a single [`WorkspaceManifest`].
pub const MAX_WORKSPACE_MANIFEST_FOLDERS: usize = 10_000;

/// Maximum number of `/`-separated segments in an explicit folder path.
pub const MAX_FOLDER_PATH_SEGMENTS: usize = 64;

/// Maximum UTF-8 byte length of any single segment in a folder path or renamed item name.
pub const MAX_FOLDER_SEGMENT_BYTES: usize = 200;

/// Maximum number of custom key/value attributes permitted in [`DocumentMetadata`].
pub const MAX_CUSTOM_ATTRIBUTES: usize = 256;

/// Maximum number of custom key/value attributes permitted in [`WorkspaceManifest`]
/// (accommodates per-entry resource/share bindings plus workspace-level attributes).
pub const MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES: usize =
    MAX_WORKSPACE_MANIFEST_ENTRIES * 2 + MAX_CUSTOM_ATTRIBUTES;

/// Block-padding quantum (256 bytes) applied to serialized metadata prior to encryption
/// to conceal exact filename and virtual-path lengths.
const METADATA_PADDING_BLOCK: usize = 256;

/// Hard upper bound on serialized metadata wire size (1 MiB) to reject malformed frames early.
const MAX_ENCRYPTED_METADATA_LEN: usize = 1024 * 1024;

/// Hard upper bound on serialized workspace manifest wire size (8 MiB).
const MAX_ENCRYPTED_WORKSPACE_MANIFEST_LEN: usize = 8 * 1024 * 1024;

const WORKSPACE_ID_SALT: &[u8] = b"veil-opaque-workspace-id-salt-v1";
const WORKSPACE_ID_DOMAIN: &[u8] = b"veil-opaque-workspace-id-v1";
const BLOB_NAMING_SALT: &[u8] = b"veil-opaque-blob-naming-salt-v1";
const BLOB_NAMING_DOMAIN: &[u8] = b"veil-opaque-blob-name-v1";
const WORKSPACE_BLOB_NAMING_DOMAIN: &[u8] = b"veil-workspace-blob-name-v1";
const METADATA_AAD_DOMAIN: &[u8] = b"veil-encrypted-metadata-aad-v1";
const WORKSPACE_MANIFEST_AAD_DOMAIN: &[u8] = b"veil-encrypted-workspace-manifest-aad-v1";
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

fn is_valid_opaque_suffix(suffix: &str) -> bool {
    let is_keyed_digest = suffix.len() == 64
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));

    let is_canonical_uuid_v4 = suffix.len() == 36
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
        && Uuid::try_parse(suffix).is_ok_and(|u| u.get_version() == Some(UuidVersion::Random));

    is_keyed_digest || is_canonical_uuid_v4
}

/// Validated opaque identifier for a workspace storage partition.
///
/// Guarantees zero syntactic or semantic leakage of plaintext workspace names,
/// organizational units, or folder paths: only `ws_<uuid-v4>` (random) and
/// `ws_<64-lowercase-hex>` (keyed HKDF-SHA256 digest) forms are accepted.
/// Compatible with `veil_storage::WorkspaceId` and maps 1-to-1 to Nextcloud
/// shared folders (`/Veil/<workspace-id>/<blob-id>`), S3 prefixes, `OneDrive`
/// libraries, and Google Shared Drives.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// Generates a random CSPRNG `UUIDv4`-backed opaque workspace identifier (`ws_<uuid-v4>`).
    #[must_use]
    pub fn random() -> Self {
        let id = Uuid::new_v4();
        Self(format!("{OPAQUE_WORKSPACE_PREFIX}{id}"))
    }

    /// Deterministically derives a 256-bit keyed-hash opaque workspace identifier
    /// (`ws_<64-lowercase-hex>`) from `key` and arbitrary `domain_input` bytes using
    /// HKDF-SHA256 inside page-isolated [`SecretBuffer`] intermediate storage.
    pub fn derive_keyed(key: &BlobNamingKey, domain_input: &[u8]) -> Result<Self, CryptoError> {
        let key_bytes = key.try_as_bytes()?;
        let hk = Hkdf::<Sha256>::new(Some(WORKSPACE_ID_SALT), key_bytes);
        let input_len = u64::try_from(domain_input.len()).unwrap_or(u64::MAX);

        let info_len = WORKSPACE_ID_DOMAIN
            .len()
            .checked_add(8)
            .and_then(|n| n.checked_add(domain_input.len()))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "workspace id naming domain input length overflow".to_owned(),
                )
            })?;
        let mut info = SecretBuffer::zeroed(info_len, BULK_PAYLOAD_LOCK_POLICY)?;
        {
            let dst = info.as_mut_slice();
            let dlen = WORKSPACE_ID_DOMAIN.len();
            dst[..dlen].copy_from_slice(WORKSPACE_ID_DOMAIN);
            dst[dlen..dlen + 8].copy_from_slice(&input_len.to_be_bytes());
            dst[dlen + 8..].copy_from_slice(domain_input);
        }

        let mut digest = [0u8; 32];
        hk.expand(info.as_slice(), &mut digest).map_err(|_| {
            CryptoError::KeyDerivationFailed(
                "HKDF-SHA256 workspace id naming expansion failed".to_owned(),
            )
        })?;
        Ok(Self(format!(
            "{OPAQUE_WORKSPACE_PREFIX}{}",
            hex::encode(digest)
        )))
    }

    /// Deterministically derives an uncorrelatable opaque [`WorkspaceId`] from an
    /// organization identifier and client-side workspace label, leaking zero plaintext
    /// workspace name.
    pub fn derive_for_workspace(
        key: &BlobNamingKey,
        organization_id: &str,
        workspace_label: &str,
    ) -> Result<Self, CryptoError> {
        let org_bytes = organization_id.as_bytes();
        let label_bytes = workspace_label.as_bytes();
        let org_len = u64::try_from(org_bytes.len()).unwrap_or(u64::MAX);
        let label_len = u64::try_from(label_bytes.len()).unwrap_or(u64::MAX);

        let input_len = 8usize
            .checked_add(org_bytes.len())
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(label_bytes.len()))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata("workspace naming input length overflow".to_owned())
            })?;
        let mut input = SecretBuffer::zeroed(input_len, BULK_PAYLOAD_LOCK_POLICY)?;
        {
            let dst = input.as_mut_slice();
            let org_end = 8 + org_bytes.len();
            dst[..8].copy_from_slice(&org_len.to_be_bytes());
            dst[8..org_end].copy_from_slice(org_bytes);
            dst[org_end..org_end + 8].copy_from_slice(&label_len.to_be_bytes());
            dst[org_end + 8..].copy_from_slice(label_bytes);
        }
        Self::derive_keyed(key, input.as_slice())
    }

    /// Validates that `raw` conforms to Veil's strict opaque workspace identifier grammar
    /// (`ws_<uuid-v4>` or `ws_<64-lowercase-hex>`), rejecting plaintext names, extensions,
    /// path separators, or traversal tokens.
    pub fn parse(raw: impl Into<String>) -> Result<Self, CryptoError> {
        let candidate = raw.into();
        if candidate.len() > MAX_OPAQUE_WORKSPACE_ID_LEN {
            return Err(CryptoError::InvalidMetadata(
                "opaque workspace identifier exceeds maximum length".to_owned(),
            ));
        }
        let Some(suffix) = candidate.strip_prefix(OPAQUE_WORKSPACE_PREFIX) else {
            return Err(CryptoError::InvalidMetadata(format!(
                "opaque workspace identifier must start with `{OPAQUE_WORKSPACE_PREFIX}`"
            )));
        };

        if !is_valid_opaque_suffix(suffix) {
            return Err(CryptoError::InvalidMetadata(
                "opaque workspace identifier must be `ws_<uuid-v4>` or `ws_<64-lowercase-hex>`"
                    .to_owned(),
            ));
        }

        Ok(Self(candidate))
    }

    /// Returns the opaque workspace identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for WorkspaceId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for WorkspaceId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for WorkspaceId {
    type Error = CryptoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for WorkspaceId {
    type Error = CryptoError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<WorkspaceId> for String {
    fn from(id: WorkspaceId) -> Self {
        id.0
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

    /// Derives an uncorrelatable workspace- and version-scoped [`OpaqueBlobName`] so
    /// identical virtual paths in different workspaces always yield independent opaque IDs.
    pub fn derive_for_workspace_document(
        key: &BlobNamingKey,
        workspace_id: &WorkspaceId,
        virtual_path: &str,
        version: u64,
    ) -> Result<Self, CryptoError> {
        let ws_bytes = workspace_id.as_str().as_bytes();
        let ws_len = u64::try_from(ws_bytes.len()).unwrap_or(u64::MAX);
        let path_bytes = virtual_path.as_bytes();
        let path_len = u64::try_from(path_bytes.len()).unwrap_or(u64::MAX);

        let input_len = WORKSPACE_BLOB_NAMING_DOMAIN
            .len()
            .checked_add(8)
            .and_then(|n| n.checked_add(ws_bytes.len()))
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(path_bytes.len()))
            .and_then(|n| n.checked_add(8))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata("workspace document naming length overflow".to_owned())
            })?;
        let mut input = SecretBuffer::zeroed(input_len, BULK_PAYLOAD_LOCK_POLICY)?;
        {
            let dst = input.as_mut_slice();
            let mut offset = 0usize;
            write_slice_bytes(dst, &mut offset, WORKSPACE_BLOB_NAMING_DOMAIN)?;
            write_slice_bytes(dst, &mut offset, &ws_len.to_be_bytes())?;
            write_slice_bytes(dst, &mut offset, ws_bytes)?;
            write_slice_bytes(dst, &mut offset, &path_len.to_be_bytes())?;
            write_slice_bytes(dst, &mut offset, path_bytes)?;
            write_slice_bytes(dst, &mut offset, &version.to_be_bytes())?;
            debug_assert_eq!(offset, input_len);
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

        if !is_valid_opaque_suffix(suffix) {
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

impl FromStr for OpaqueBlobName {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for OpaqueBlobName {
    type Error = CryptoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for OpaqueBlobName {
    type Error = CryptoError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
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
        if self.custom_attributes.len() > MAX_CUSTOM_ATTRIBUTES {
            return Err(CryptoError::InvalidMetadata(format!(
                "document metadata custom_attributes exceeds maximum ({MAX_CUSTOM_ATTRIBUTES})"
            )));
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
/// encrypted client-side before leaving the trusted client execution context. Every
/// metadata frame binds its owning opaque [`WorkspaceId`] into AEAD Associated Data (AAD)
/// so metadata headers cannot be transplanted across workspaces.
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
    /// fresh CSPRNG nonce, binding `workspace_id` and `context_aad` into AEAD AAD.
    pub fn seal(
        workspace_id: &WorkspaceId,
        metadata: &DocumentMetadata,
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        context_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        metadata.validate()?;
        let padded = serialize_and_pad_metadata(metadata, BULK_PAYLOAD_LOCK_POLICY)?;
        let aad = build_metadata_aad(METADATA_SCHEMA_VERSION, workspace_id, context_aad);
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

    /// Authenticates, decrypts into a page-isolated, core-dump-excluded
    /// [`ZeroizingPlaintext`] ([`SecretBuffer`]), unpads, and validates the client-side
    /// [`DocumentMetadata`] bound to `workspace_id` and `context_aad`.
    pub fn open(
        &self,
        workspace_id: &WorkspaceId,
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
        let aad = build_metadata_aad(self.schema_version, workspace_id, context_aad);
        let decrypted = decrypt_bytes(key, &aad, &self.ciphertext)?;
        unpad_and_deserialize_metadata(decrypted.as_slice())
    }

    /// Re-encrypts this metadata manifest under a new workspace binding, key, cipher suite,
    /// and/or context AAD with a freshly generated CSPRNG nonce.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate(
        &self,
        old_workspace_id: &WorkspaceId,
        old_key: &PayloadKey,
        old_context_aad: &[u8],
        new_workspace_id: &WorkspaceId,
        new_cipher: CipherSuite,
        new_key: &PayloadKey,
        new_context_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        let manifest = self.open(old_workspace_id, old_key, old_context_aad)?;
        Self::seal(
            new_workspace_id,
            &manifest,
            new_cipher,
            new_key,
            new_context_aad,
        )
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

type PathRewritePairs = Vec<(String, String)>;

/// Kind of workspace manifest item targeted by a rename, move, or delete mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestItemKind {
    /// A workspace folder (explicit in `folders` or implicit ancestor of `entries`).
    Folder,
    /// A workspace document entry in `entries`.
    File,
}

/// Result of adding an explicit folder (and any missing intermediate ancestors) to a [`WorkspaceManifest`].
///
/// Redacts decrypted folder paths in [`fmt::Debug`] and zeroizes all path strings on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ManifestFolderAddResult {
    /// Canonical path of the newly created folder.
    pub folder_path: String,
    /// Explicit folder paths inserted into `WorkspaceManifest::folders`, in deterministic top-down order.
    pub created_folders: Vec<String>,
}

impl fmt::Debug for ManifestFolderAddResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestFolderAddResult")
            .field("folder_path", &"<REDACTED>")
            .field("created_folder_count", &self.created_folders.len())
            .finish()
    }
}

impl Zeroize for ManifestFolderAddResult {
    fn zeroize(&mut self) {
        self.folder_path.zeroize();
        for folder in &mut self.created_folders {
            folder.zeroize();
        }
        self.created_folders.clear();
    }
}

impl Drop for ManifestFolderAddResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ManifestFolderAddResult {}

/// Result of atomically renaming a file or folder subtree inside a [`WorkspaceManifest`].
///
/// Redacts decrypted paths in [`fmt::Debug`] and zeroizes all path strings on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ManifestRenameResult {
    /// Original canonical path of the renamed file or folder.
    pub old_path: String,
    /// New canonical path of the renamed file or folder.
    pub new_path: String,
    /// `(old_path, new_path)` pairs for every affected file entry.
    pub renamed_files: Vec<(String, String)>,
    /// `(old_path, new_path)` pairs for every affected folder (explicit or implicit).
    pub renamed_folders: Vec<(String, String)>,
}

impl fmt::Debug for ManifestRenameResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestRenameResult")
            .field("old_path", &"<REDACTED>")
            .field("new_path", &"<REDACTED>")
            .field("renamed_file_count", &self.renamed_files.len())
            .field("renamed_folder_count", &self.renamed_folders.len())
            .finish()
    }
}

impl Zeroize for ManifestRenameResult {
    fn zeroize(&mut self) {
        self.old_path.zeroize();
        self.new_path.zeroize();
        for (old_p, new_p) in &mut self.renamed_files {
            old_p.zeroize();
            new_p.zeroize();
        }
        self.renamed_files.clear();
        for (old_p, new_p) in &mut self.renamed_folders {
            old_p.zeroize();
            new_p.zeroize();
        }
        self.renamed_folders.clear();
    }
}

impl Drop for ManifestRenameResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ManifestRenameResult {}

/// Result of atomically moving a file or folder subtree inside a [`WorkspaceManifest`].
///
/// Redacts decrypted paths in [`fmt::Debug`] and zeroizes all path strings on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ManifestMoveResult {
    /// Original canonical path of the moved file or folder.
    pub source_path: String,
    /// Final canonical path of the moved file or folder under its new parent.
    pub destination_path: String,
    /// `(old_path, new_path)` pairs for every affected file entry.
    pub moved_files: Vec<(String, String)>,
    /// `(old_path, new_path)` pairs for every affected folder (explicit or implicit).
    pub moved_folders: Vec<(String, String)>,
}

impl fmt::Debug for ManifestMoveResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestMoveResult")
            .field("source_path", &"<REDACTED>")
            .field("destination_path", &"<REDACTED>")
            .field("moved_file_count", &self.moved_files.len())
            .field("moved_folder_count", &self.moved_folders.len())
            .finish()
    }
}

impl Zeroize for ManifestMoveResult {
    fn zeroize(&mut self) {
        self.source_path.zeroize();
        self.destination_path.zeroize();
        for (old_p, new_p) in &mut self.moved_files {
            old_p.zeroize();
            new_p.zeroize();
        }
        self.moved_files.clear();
        for (old_p, new_p) in &mut self.moved_folders {
            old_p.zeroize();
            new_p.zeroize();
        }
        self.moved_folders.clear();
    }
}

impl Drop for ManifestMoveResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ManifestMoveResult {}

/// Result of atomically deleting a file or folder subtree from a [`WorkspaceManifest`].
///
/// Redacts decrypted paths in [`fmt::Debug`] and zeroizes all path strings on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ManifestDeleteResult {
    /// Canonical path of the deleted file or folder.
    pub deleted_path: String,
    /// `(virtual_path, blob_name)` pairs for every removed file entry.
    pub deleted_files: Vec<(String, OpaqueBlobName)>,
    /// Canonical paths of all removed folders (target plus descendants, in deterministic order).
    pub deleted_folders: Vec<String>,
    /// Deduplicated opaque blobs no longer referenced by any remaining manifest entry.
    pub unreferenced_blobs: Vec<OpaqueBlobName>,
}

impl fmt::Debug for ManifestDeleteResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestDeleteResult")
            .field("deleted_path", &"<REDACTED>")
            .field("deleted_file_count", &self.deleted_files.len())
            .field("deleted_folder_count", &self.deleted_folders.len())
            .field("unreferenced_blob_count", &self.unreferenced_blobs.len())
            .finish()
    }
}

impl Zeroize for ManifestDeleteResult {
    fn zeroize(&mut self) {
        self.deleted_path.zeroize();
        for (path, _) in &mut self.deleted_files {
            path.zeroize();
        }
        self.deleted_files.clear();
        for folder in &mut self.deleted_folders {
            folder.zeroize();
        }
        self.deleted_folders.clear();
        self.unreferenced_blobs.clear();
    }
}

impl Drop for ManifestDeleteResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ManifestDeleteResult {}

/// Typed, zero-leakage error returned by [`WorkspaceManifest`] folder and item mutation helpers.
///
/// Neither [`fmt::Display`] nor [`fmt::Debug`] ever includes decrypted folder names or paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestMutationError {
    /// Provided path or segment failed canonical or safety validation.
    InvalidPath,
    /// Target file, folder, or destination folder does not exist in the manifest.
    NotFound,
    /// Target folder already exists (explicitly or implicitly) or rename is an exact no-op.
    AlreadyExists,
    /// Target path collides with an existing file or folder (exact or ASCII case-insensitive).
    Conflict,
    /// Resulting folder or file hierarchy depth exceeds the maximum allowed depth.
    DepthExceeded,
    /// Adding explicit folders would exceed [`MAX_WORKSPACE_MANIFEST_FOLDERS`].
    FolderCountExceeded,
    /// Move destination is invalid (e.g., current parent, file target, or self/descendant cycle).
    InvalidMoveTarget,
    /// Non-recursive delete attempted on a folder that still contains files or subfolders.
    FolderNotEmpty {
        /// Total descendant file count inside the folder.
        child_file_count: usize,
        /// Total descendant folder count (explicit + implicit union) inside the folder.
        child_folder_count: usize,
        /// Number of descendant files carrying explicit per-document sharing restrictions (`shares:<res_id>`).
        restricted_file_count: usize,
    },
    /// Staged manifest failed structural validation before commit.
    ValidationFailed,
}

impl fmt::Display for ManifestMutationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => f.write_str("invalid folder or item path"),
            Self::NotFound => f.write_str("target item not found"),
            Self::AlreadyExists => f.write_str("target folder or item already exists"),
            Self::Conflict => f.write_str("path collides with an existing file or folder"),
            Self::DepthExceeded => {
                f.write_str("folder hierarchy depth exceeds maximum allowed depth")
            }
            Self::FolderCountExceeded => {
                f.write_str("workspace folder count exceeds maximum allowed limit")
            }
            Self::InvalidMoveTarget => f.write_str("invalid move destination"),
            Self::FolderNotEmpty { .. } => f.write_str("folder is not empty"),
            Self::ValidationFailed => f.write_str("manifest validation failed"),
        }
    }
}

impl std::error::Error for ManifestMutationError {}

/// Unvalidated wire representation used solely by `serde::Deserialize` so every JSON
/// deserialization of [`WorkspaceManifest`] is enforced through [`WorkspaceManifest::validate`].
#[derive(Deserialize)]
struct WorkspaceManifestWire {
    workspace_id: WorkspaceId,
    display_name: String,
    revision: u64,
    created_at: DateTime<Utc>,
    modified_at: DateTime<Utc>,
    #[serde(default)]
    entries: BTreeMap<String, OpaqueBlobName>,
    #[serde(default)]
    folders: BTreeSet<String>,
    #[serde(default)]
    custom_attributes: BTreeMap<String, String>,
    #[serde(default)]
    key_chain: Vec<WrappedWorkspaceKeyLink>,
}

/// Client-side plaintext workspace manifest mapping virtual document paths to opaque
/// [`OpaqueBlobName`] identifiers within a single workspace partition.
///
/// Never transmitted in plaintext to the Orchestration Server or storage backends.
/// Automatically zeroizes sensitive strings and virtual-path mappings when dropped, and
/// redacts plaintext workspace names and entries in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WorkspaceManifestWire")]
pub struct WorkspaceManifest {
    /// Opaque workspace identifier that owns this manifest.
    pub workspace_id: WorkspaceId,
    /// Client-side plaintext workspace display name (never exposed on untrusted storage).
    pub display_name: String,
    /// Monotonic manifest revision starting at `1`.
    pub revision: u64,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
    /// UTC last-modification timestamp (`>= created_at`).
    pub modified_at: DateTime<Utc>,
    /// Client-side mapping from normalized virtual paths to opaque blob identifiers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, OpaqueBlobName>,
    /// Client-side set of explicit normalized folder paths (leading `/`, no trailing `/`, never `"/"`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub folders: BTreeSet<String>,
    /// Optional client-only key/value workspace attributes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_attributes: BTreeMap<String, String>,
    /// Authenticated historical `WKEK` key chain links (`WKEK(v+1)` wrapping `WKEK(v)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_chain: Vec<WrappedWorkspaceKeyLink>,
}

impl TryFrom<WorkspaceManifestWire> for WorkspaceManifest {
    type Error = CryptoError;

    fn try_from(wire: WorkspaceManifestWire) -> Result<Self, Self::Error> {
        let manifest = Self {
            workspace_id: wire.workspace_id,
            display_name: wire.display_name,
            revision: wire.revision,
            created_at: wire.created_at,
            modified_at: wire.modified_at,
            entries: wire.entries,
            folders: wire.folders,
            custom_attributes: wire.custom_attributes,
            key_chain: wire.key_chain,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

impl WorkspaceManifest {
    /// Constructs and validates a new [`WorkspaceManifest`].
    pub fn new(
        workspace_id: WorkspaceId,
        display_name: impl Into<String>,
        revision: u64,
        created_at: DateTime<Utc>,
        modified_at: DateTime<Utc>,
    ) -> Result<Self, CryptoError> {
        let manifest = Self {
            workspace_id,
            display_name: display_name.into(),
            revision,
            created_at,
            modified_at,
            entries: BTreeMap::new(),
            folders: BTreeSet::new(),
            custom_attributes: BTreeMap::new(),
            key_chain: Vec::new(),
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates all structural invariants of this workspace manifest.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.display_name.is_empty() || self.display_name.contains('\0') {
            return Err(CryptoError::InvalidMetadata(
                "workspace display_name must be non-empty and must not contain NUL bytes"
                    .to_owned(),
            ));
        }
        if self.revision == 0 {
            return Err(CryptoError::InvalidMetadata(
                "workspace manifest revision must be >= 1".to_owned(),
            ));
        }
        if self.modified_at < self.created_at {
            return Err(CryptoError::InvalidMetadata(
                "workspace manifest modified_at timestamp precedes created_at".to_owned(),
            ));
        }
        if self.entries.len() > MAX_WORKSPACE_MANIFEST_ENTRIES {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest entries count ({}) exceeds maximum ({MAX_WORKSPACE_MANIFEST_ENTRIES})",
                self.entries.len()
            )));
        }
        if self.folders.len() > MAX_WORKSPACE_MANIFEST_FOLDERS {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest folders count ({}) exceeds maximum ({MAX_WORKSPACE_MANIFEST_FOLDERS})",
                self.folders.len()
            )));
        }
        if self.custom_attributes.len() > MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest custom_attributes count ({}) exceeds maximum ({MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES})",
                self.custom_attributes.len()
            )));
        }

        self.validate_entries_and_folders()?;

        for (k, v) in &self.custom_attributes {
            if k.is_empty() || k.contains('\0') || v.contains('\0') {
                return Err(CryptoError::InvalidMetadata(
                    "custom workspace attributes must not contain empty keys or NUL bytes"
                        .to_owned(),
                ));
            }
        }
        if self.key_chain.len() > MAX_WORKSPACE_KEY_CHAIN_LINKS {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest key_chain exceeds maximum allowed links ({MAX_WORKSPACE_KEY_CHAIN_LINKS})"
            )));
        }
        let mut seen_pairs = BTreeSet::new();
        for link in &self.key_chain {
            link.validate()?;
            if link.workspace_id != self.workspace_id.as_str() {
                return Err(CryptoError::InvalidMetadata(format!(
                    "key_chain link workspace_id `{}` does not match manifest workspace_id `{}`",
                    link.workspace_id, self.workspace_id
                )));
            }
            if !seen_pairs.insert((link.parent_wk_version, link.wrapped_wk_version)) {
                return Err(CryptoError::InvalidMetadata(format!(
                    "duplicate WKEK chain link ({} -> {}) in workspace manifest",
                    link.parent_wk_version, link.wrapped_wk_version
                )));
            }
        }
        Ok(())
    }

    fn validate_entries_and_folders(&self) -> Result<(), CryptoError> {
        let mut entries_ci = BTreeSet::new();
        for virtual_path in self.entries.keys() {
            validate_virtual_path(virtual_path)?;
            entries_ci.insert(virtual_path.to_ascii_lowercase());
        }

        let mut folders_ci: BTreeMap<String, &str> = BTreeMap::new();
        for folder_path in &self.folders {
            validate_folder_path(folder_path)?;
            let folder_lower = folder_path.to_ascii_lowercase();
            if let Some(existing) = folders_ci.get(&folder_lower) {
                if *existing != folder_path.as_str() {
                    return Err(CryptoError::InvalidMetadata(
                        "workspace manifest contains duplicate folders differing only by ASCII case"
                            .to_owned(),
                    ));
                }
            } else {
                folders_ci.insert(folder_lower.clone(), folder_path.as_str());
            }
            if entries_ci.contains(&folder_lower) {
                return Err(CryptoError::InvalidMetadata(
                    "workspace manifest contains a file and folder sharing the same path"
                        .to_owned(),
                ));
            }
            for ancestor in strict_ancestors(folder_path) {
                let ancestor_lower = ancestor.to_ascii_lowercase();
                if entries_ci.contains(&ancestor_lower) {
                    return Err(CryptoError::InvalidMetadata(
                        "workspace manifest contains a file path acting as a folder ancestor"
                            .to_owned(),
                    ));
                }
                if let Some(existing) = folders_ci.get(&ancestor_lower) {
                    if *existing != ancestor {
                        return Err(CryptoError::InvalidMetadata(
                            "workspace manifest contains folder ancestors differing only by ASCII case"
                                .to_owned(),
                        ));
                    }
                } else {
                    folders_ci.insert(ancestor_lower, ancestor);
                }
            }
        }

        for virtual_path in self.entries.keys() {
            for ancestor in strict_ancestors(virtual_path) {
                let ancestor_lower = ancestor.to_ascii_lowercase();
                if self.entries.contains_key(ancestor) || entries_ci.contains(&ancestor_lower) {
                    return Err(CryptoError::InvalidMetadata(
                        "workspace manifest contains a file path acting as a folder ancestor"
                            .to_owned(),
                    ));
                }
                if let Some(explicit_folder) = folders_ci.get(&ancestor_lower)
                    && *explicit_folder != ancestor
                {
                    return Err(CryptoError::InvalidMetadata(
                        "workspace manifest contains a folder colliding by ASCII case with an entry ancestor"
                            .to_owned(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Inserts or updates a virtual-path entry in this workspace manifest.
    pub fn record_entry(
        &mut self,
        virtual_path: impl Into<String>,
        blob_name: OpaqueBlobName,
    ) -> Result<(), CryptoError> {
        let path = virtual_path.into();
        validate_virtual_path(&path)?;
        if !self.entries.contains_key(&path) && self.entries.len() >= MAX_WORKSPACE_MANIFEST_ENTRIES
        {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest entries exceed maximum ({MAX_WORKSPACE_MANIFEST_ENTRIES})"
            )));
        }
        let path_lower = path.to_ascii_lowercase();
        let path_prefix_lower = format!("{path_lower}/");
        for folder in &self.folders {
            let folder_lower = folder.to_ascii_lowercase();
            if folder_lower == path_lower || folder_lower.starts_with(&path_prefix_lower) {
                return Err(CryptoError::InvalidMetadata(
                    "workspace manifest entry collides with an existing folder path".to_owned(),
                ));
            }
        }
        for existing in self.entries.keys() {
            if existing == &path {
                continue;
            }
            let existing_lower = existing.to_ascii_lowercase();
            if existing_lower.starts_with(&path_prefix_lower) {
                return Err(CryptoError::InvalidMetadata(
                    "workspace manifest entry would act as an ancestor of an existing file"
                        .to_owned(),
                ));
            }
        }
        for ancestor in strict_ancestors(&path) {
            if self
                .entries
                .keys()
                .any(|existing| existing.eq_ignore_ascii_case(ancestor))
            {
                return Err(CryptoError::InvalidMetadata(
                    "workspace manifest entry ancestor collides with an existing file".to_owned(),
                ));
            }
            for folder in &self.folders {
                if (folder.eq_ignore_ascii_case(ancestor) && folder != ancestor)
                    || strict_ancestors(folder)
                        .into_iter()
                        .any(|fa| fa.eq_ignore_ascii_case(ancestor) && fa != ancestor)
                {
                    return Err(CryptoError::InvalidMetadata(
                        "workspace manifest entry ancestor collides by ASCII case with an explicit folder"
                            .to_owned(),
                    ));
                }
            }
        }
        self.entries.insert(path, blob_name);
        Ok(())
    }

    /// Collects all existing folder paths (explicit entries in `self.folders`, their ancestors,
    /// and all implicit ancestor directories derived from `self.entries`).
    fn collect_all_folders(&self) -> BTreeSet<String> {
        let mut all = BTreeSet::new();
        for folder in &self.folders {
            all.insert(folder.clone());
            for ancestor in strict_ancestors(folder) {
                all.insert(ancestor.to_owned());
            }
        }
        for entry_path in self.entries.keys() {
            for ancestor in strict_ancestors(entry_path) {
                all.insert(ancestor.to_owned());
            }
        }
        all
    }

    /// Atomically adds `canonical_folder_path` and any missing intermediate ancestor folders to
    /// `self.folders`.
    ///
    /// Rejects existing folders (explicit or implicit, exact or ASCII case-insensitive) with
    /// [`ManifestMutationError::AlreadyExists`], and collisions with existing files (or
    /// case-mismatched ancestor folders) with [`ManifestMutationError::Conflict`].
    pub fn add_folder(
        &mut self,
        canonical_folder_path: &str,
    ) -> Result<ManifestFolderAddResult, ManifestMutationError> {
        validate_folder_path_for_mutation(canonical_folder_path)?;

        let all_folders = self.collect_all_folders();
        if all_folders
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(canonical_folder_path))
        {
            return Err(ManifestMutationError::AlreadyExists);
        }

        let prefixes = ancestors_inclusive(canonical_folder_path);
        for prefix in &prefixes {
            if self
                .entries
                .keys()
                .any(|entry| entry.eq_ignore_ascii_case(prefix))
            {
                return Err(ManifestMutationError::Conflict);
            }
        }
        for ancestor in strict_ancestors(canonical_folder_path) {
            if all_folders
                .iter()
                .any(|existing| existing != ancestor && existing.eq_ignore_ascii_case(ancestor))
            {
                return Err(ManifestMutationError::Conflict);
            }
        }

        let mut staged = self.clone();
        let mut created_folders = Vec::new();
        for prefix in prefixes {
            if !staged.folders.contains(prefix) {
                if staged.folders.len() >= MAX_WORKSPACE_MANIFEST_FOLDERS {
                    return Err(ManifestMutationError::FolderCountExceeded);
                }
                let owned = prefix.to_owned();
                staged.folders.insert(owned.clone());
                created_folders.push(owned);
            }
        }

        staged
            .validate()
            .map_err(|_| ManifestMutationError::ValidationFailed)?;
        *self = staged;

        Ok(ManifestFolderAddResult {
            folder_path: canonical_folder_path.to_owned(),
            created_folders,
        })
    }

    /// Atomically renames a file or folder (and all descendant folders/entries) in place.
    ///
    /// Supports both explicit and implicit folders, enforces ASCII case-insensitive collision
    /// safety while excluding the renamed item/subtree itself (allowing case-only renames such as
    /// `/reports` -> `/Reports`), rejects exact no-ops, and leaves `self` untouched on any error.
    pub fn rename_item(
        &mut self,
        kind: ManifestItemKind,
        current_path: &str,
        new_name: &str,
    ) -> Result<ManifestRenameResult, ManifestMutationError> {
        validate_folder_segment(new_name).map_err(|_| ManifestMutationError::InvalidPath)?;
        validate_existing_item_path(current_path)?;

        let new_path = match parent_folder(current_path) {
            Some(parent) => format!("{parent}/{new_name}"),
            None => format!("/{new_name}"),
        };

        let all_folders = self.collect_all_folders();
        self.ensure_item_exists(kind, current_path, &all_folders)?;

        if current_path == new_path {
            return Err(ManifestMutationError::AlreadyExists);
        }

        let mut staged = self.clone();
        let (renamed_files, renamed_folders) = match kind {
            ManifestItemKind::File => {
                staged.relocate_file_staged(current_path, &new_path, &all_folders)?
            }
            ManifestItemKind::Folder => {
                staged.rewrite_folder_subtree_staged(current_path, &new_path, &all_folders)?
            }
        };

        staged
            .validate()
            .map_err(|_| ManifestMutationError::ValidationFailed)?;
        *self = staged;

        Ok(ManifestRenameResult {
            old_path: current_path.to_owned(),
            new_path,
            renamed_files,
            renamed_folders,
        })
    }

    /// Atomically moves a file or folder subtree under `destination_folder_path` (`"/"` or an
    /// existing explicit/implicit folder).
    ///
    /// Rejects moves into the current parent, moves into a file, missing destinations, folder
    /// cycles (self or descendant), depth/length overflows, and ASCII case-insensitive collisions.
    /// Preserves non-root source parent folders in `self.folders` when moving out their last
    /// remaining child (provided the parent satisfies [`validate_folder_path`]) so the parent
    /// folder never vanishes unexpectedly.
    pub fn move_item(
        &mut self,
        kind: ManifestItemKind,
        source_path: &str,
        destination_folder_path: &str,
    ) -> Result<ManifestMoveResult, ManifestMutationError> {
        validate_existing_item_path(source_path)?;
        if destination_folder_path != "/" {
            validate_folder_path_for_mutation(destination_folder_path)?;
        }

        let all_folders = self.collect_all_folders();
        self.ensure_item_exists(kind, source_path, &all_folders)?;

        let source_parent = parent_folder(source_path).unwrap_or("/");
        if destination_folder_path == source_parent {
            return Err(ManifestMutationError::InvalidMoveTarget);
        }
        if kind == ManifestItemKind::Folder
            && is_path_or_descendant(destination_folder_path, source_path)
        {
            return Err(ManifestMutationError::InvalidMoveTarget);
        }

        if destination_folder_path != "/" {
            if self
                .entries
                .keys()
                .any(|entry| entry.eq_ignore_ascii_case(destination_folder_path))
            {
                return Err(ManifestMutationError::InvalidMoveTarget);
            }
            if !all_folders.contains(destination_folder_path) {
                return Err(ManifestMutationError::NotFound);
            }
        }

        let name = leaf_name(source_path);
        let destination_path = if destination_folder_path == "/" {
            format!("/{name}")
        } else {
            format!("{destination_folder_path}/{name}")
        };

        let mut staged = self.clone();
        let (moved_files, moved_folders) = match kind {
            ManifestItemKind::File => {
                staged.relocate_file_staged(source_path, &destination_path, &all_folders)?
            }
            ManifestItemKind::Folder => staged.rewrite_folder_subtree_staged(
                source_path,
                &destination_path,
                &all_folders,
            )?,
        };
        staged.preserve_parent_folder(source_path)?;

        staged
            .validate()
            .map_err(|_| ManifestMutationError::ValidationFailed)?;
        *self = staged;

        Ok(ManifestMoveResult {
            source_path: source_path.to_owned(),
            destination_path,
            moved_files,
            moved_folders,
        })
    }

    /// Atomically deletes a file or folder (empty or recursive) from the manifest.
    ///
    /// Rejects deleting `"/"`. For non-empty folders when `recursive == false`, returns
    /// [`ManifestMutationError::FolderNotEmpty`] with exact descendant file and folder counts
    /// without mutating `self`. Preserves non-root parent folders in `self.folders` when deleting
    /// their last remaining child (provided the parent satisfies [`validate_folder_path`]) and
    /// computes deduplicated `unreferenced_blobs` (removed blobs no longer referenced by any
    /// remaining manifest entry).
    pub fn delete_item(
        &mut self,
        kind: ManifestItemKind,
        target_path: &str,
        recursive: bool,
    ) -> Result<ManifestDeleteResult, ManifestMutationError> {
        validate_existing_item_path(target_path)?;

        let mut staged = self.clone();
        let result = match kind {
            ManifestItemKind::File => staged.delete_file_staged(target_path)?,
            ManifestItemKind::Folder => staged.delete_folder_staged(target_path, recursive)?,
        };

        staged
            .validate()
            .map_err(|_| ManifestMutationError::ValidationFailed)?;
        *self = staged;
        Ok(result)
    }

    fn ensure_item_exists(
        &self,
        kind: ManifestItemKind,
        path: &str,
        all_folders: &BTreeSet<String>,
    ) -> Result<(), ManifestMutationError> {
        let exists = match kind {
            ManifestItemKind::File => self.entries.contains_key(path),
            ManifestItemKind::Folder => all_folders.contains(path),
        };
        if exists {
            Ok(())
        } else {
            Err(ManifestMutationError::NotFound)
        }
    }

    fn preserve_parent_folder(&mut self, child_path: &str) -> Result<(), ManifestMutationError> {
        let Some(parent) = parent_folder(child_path) else {
            return Ok(());
        };
        if self.folders.contains(parent) {
            return Ok(());
        }
        // Only promote an implicit parent into `self.folders` when moving or deleting its last
        // remaining child. If other child files or child folders remain, `parent` is already
        // preserved implicitly without consuming a folder slot or upgrading V1 -> V3.
        let has_remaining_children = self
            .entries
            .keys()
            .any(|path| is_strict_descendant(path, parent))
            || self
                .folders
                .iter()
                .any(|folder| is_strict_descendant(folder, parent));
        if has_remaining_children {
            return Ok(());
        }
        // Valid pre-Story-#181 manifests may contain entries inside implicit folders that violate
        // `validate_folder_path` (e.g. `/CON/doc.md` or >200-byte segments). Skip inserting such
        // legacy parents into `self.folders` so deleting or moving files out of them succeeds.
        if validate_folder_path(parent).is_err() {
            return Ok(());
        }
        if self.folders.len() >= MAX_WORKSPACE_MANIFEST_FOLDERS {
            return Err(ManifestMutationError::FolderCountExceeded);
        }
        self.folders.insert(parent.to_owned());
        Ok(())
    }

    fn migrate_resource_attributes_2phase(
        custom_attributes: &mut BTreeMap<String, String>,
        rewrites: &[(String, String)],
    ) {
        // Phase 1: remove all old `res:<old_path>` keys first so overlapping or case-only
        // renames never clobber a newly written sibling key.
        let mut to_insert = Vec::with_capacity(rewrites.len());
        for (old_path, new_path) in rewrites {
            let old_key = format!("{MANIFEST_RESOURCE_ATTR_PREFIX}{old_path}");
            if let Some(resource_id) = custom_attributes.remove(&old_key) {
                to_insert.push((
                    format!("{MANIFEST_RESOURCE_ATTR_PREFIX}{new_path}"),
                    resource_id,
                ));
            }
        }
        // Phase 2: insert all migrated `res:<new_path>` keys.
        for (new_key, resource_id) in to_insert {
            custom_attributes.insert(new_key, resource_id);
        }
    }

    fn cleanup_deleted_resource_attributes(
        custom_attributes: &mut BTreeMap<String, String>,
        deleted_files: &[(String, OpaqueBlobName)],
    ) {
        let mut removed_resource_ids = BTreeSet::new();
        for (deleted_path, _) in deleted_files {
            let res_key = format!("{MANIFEST_RESOURCE_ATTR_PREFIX}{deleted_path}");
            if let Some(resource_id) = custom_attributes.remove(&res_key) {
                removed_resource_ids.insert(resource_id);
            }
        }
        if removed_resource_ids.is_empty() {
            return;
        }
        let still_referenced: BTreeSet<String> = custom_attributes
            .iter()
            .filter(|(k, _)| k.starts_with(MANIFEST_RESOURCE_ATTR_PREFIX))
            .map(|(_, v)| v.clone())
            .collect();
        for resource_id in removed_resource_ids {
            if !still_referenced.contains(&resource_id) {
                custom_attributes.remove(&format!("{MANIFEST_SHARES_ATTR_PREFIX}{resource_id}"));
            }
        }
    }

    fn count_restricted_files(&self, files: &[(String, OpaqueBlobName)]) -> usize {
        files
            .iter()
            .filter(|(file_path, _)| {
                self.custom_attributes
                    .get(&format!("{MANIFEST_RESOURCE_ATTR_PREFIX}{file_path}"))
                    .and_then(|res_id| {
                        self.custom_attributes
                            .get(&format!("{MANIFEST_SHARES_ATTR_PREFIX}{res_id}"))
                    })
                    .is_some_and(|raw| raw.split(',').any(|entry| !entry.trim().is_empty()))
            })
            .count()
    }

    fn relocate_file_staged(
        &mut self,
        old_path: &str,
        new_path: &str,
        all_folders: &BTreeSet<String>,
    ) -> Result<(PathRewritePairs, PathRewritePairs), ManifestMutationError> {
        validate_file_path_for_mutation(new_path)?;
        if self
            .entries
            .keys()
            .any(|k| k != old_path && k.eq_ignore_ascii_case(new_path))
            || all_folders.iter().any(|f| f.eq_ignore_ascii_case(new_path))
        {
            return Err(ManifestMutationError::Conflict);
        }
        let Some(blob) = self.entries.remove(old_path) else {
            return Err(ManifestMutationError::NotFound);
        };
        self.entries.insert(new_path.to_owned(), blob);
        let moved_files = vec![(old_path.to_owned(), new_path.to_owned())];
        Self::migrate_resource_attributes_2phase(&mut self.custom_attributes, &moved_files);
        Ok((moved_files, Vec::new()))
    }

    fn rewrite_folder_subtree_staged(
        &mut self,
        old_prefix: &str,
        new_prefix: &str,
        all_folders: &BTreeSet<String>,
    ) -> Result<(PathRewritePairs, PathRewritePairs), ManifestMutationError> {
        validate_folder_path_for_mutation(new_prefix)?;
        if self
            .entries
            .keys()
            .any(|k| !is_path_or_descendant(k, old_prefix) && k.eq_ignore_ascii_case(new_prefix))
            || all_folders.iter().any(|f| {
                !is_path_or_descendant(f, old_prefix) && f.eq_ignore_ascii_case(new_prefix)
            })
        {
            return Err(ManifestMutationError::Conflict);
        }

        let mut moved_files = Vec::new();
        let affected_files: Vec<(String, OpaqueBlobName)> = self
            .entries
            .iter()
            .filter(|(k, _)| is_strict_descendant(k, old_prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (old_file, _) in &affected_files {
            self.entries.remove(old_file);
        }
        for (old_file, blob) in affected_files {
            let Some(rewritten_file) = rewrite_prefix(&old_file, old_prefix, new_prefix) else {
                return Err(ManifestMutationError::ValidationFailed);
            };
            validate_file_path_for_mutation(&rewritten_file)?;
            self.entries.insert(rewritten_file.clone(), blob);
            moved_files.push((old_file, rewritten_file));
        }
        Self::migrate_resource_attributes_2phase(&mut self.custom_attributes, &moved_files);

        let mut moved_folders = Vec::new();
        for old_folder in all_folders
            .iter()
            .filter(|f| is_path_or_descendant(f, old_prefix))
        {
            let Some(rewritten_folder) = rewrite_prefix(old_folder, old_prefix, new_prefix) else {
                return Err(ManifestMutationError::ValidationFailed);
            };
            if self.folders.contains(old_folder) {
                validate_folder_path_for_mutation(&rewritten_folder)?;
            } else {
                validate_file_path_for_mutation(&rewritten_folder)?;
            }
            moved_folders.push((old_folder.clone(), rewritten_folder));
        }

        let explicit_affected: Vec<String> = self
            .folders
            .iter()
            .filter(|f| is_path_or_descendant(f, old_prefix))
            .cloned()
            .collect();
        for old_explicit in &explicit_affected {
            self.folders.remove(old_explicit);
        }
        for old_explicit in explicit_affected {
            let Some(rewritten_explicit) = rewrite_prefix(&old_explicit, old_prefix, new_prefix)
            else {
                return Err(ManifestMutationError::ValidationFailed);
            };
            self.folders.insert(rewritten_explicit);
        }
        if !self.folders.contains(new_prefix) {
            if self.folders.len() >= MAX_WORKSPACE_MANIFEST_FOLDERS {
                return Err(ManifestMutationError::FolderCountExceeded);
            }
            self.folders.insert(new_prefix.to_owned());
        }

        Ok((moved_files, moved_folders))
    }

    fn delete_file_staged(
        &mut self,
        target_path: &str,
    ) -> Result<ManifestDeleteResult, ManifestMutationError> {
        let Some(removed_blob) = self.entries.remove(target_path) else {
            return Err(ManifestMutationError::NotFound);
        };
        let deleted_files = vec![(target_path.to_owned(), removed_blob.clone())];
        Self::cleanup_deleted_resource_attributes(&mut self.custom_attributes, &deleted_files);
        self.preserve_parent_folder(target_path)?;

        let still_referenced = self
            .entries
            .values()
            .any(|blob| blob.as_str() == removed_blob.as_str());
        let unreferenced_blobs = if still_referenced {
            Vec::new()
        } else {
            vec![removed_blob]
        };

        Ok(ManifestDeleteResult {
            deleted_path: target_path.to_owned(),
            deleted_files,
            deleted_folders: Vec::new(),
            unreferenced_blobs,
        })
    }

    fn delete_folder_staged(
        &mut self,
        target_path: &str,
        recursive: bool,
    ) -> Result<ManifestDeleteResult, ManifestMutationError> {
        let all_folders = self.collect_all_folders();
        if !all_folders.contains(target_path) {
            return Err(ManifestMutationError::NotFound);
        }

        let deleted_files: Vec<(String, OpaqueBlobName)> = self
            .entries
            .iter()
            .filter(|(k, _)| is_strict_descendant(k, target_path))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let descendant_folders: Vec<String> = all_folders
            .iter()
            .filter(|f| is_strict_descendant(f, target_path))
            .cloned()
            .collect();

        let child_file_count = deleted_files.len();
        let child_folder_count = descendant_folders.len();
        if (child_file_count > 0 || child_folder_count > 0) && !recursive {
            let restricted_file_count = self.count_restricted_files(&deleted_files);
            return Err(ManifestMutationError::FolderNotEmpty {
                child_file_count,
                child_folder_count,
                restricted_file_count,
            });
        }

        for (file_path, _) in &deleted_files {
            self.entries.remove(file_path);
        }
        Self::cleanup_deleted_resource_attributes(&mut self.custom_attributes, &deleted_files);
        let folders_to_remove: Vec<String> = self
            .folders
            .iter()
            .filter(|f| is_path_or_descendant(f, target_path))
            .cloned()
            .collect();
        for folder in folders_to_remove {
            self.folders.remove(&folder);
        }
        self.preserve_parent_folder(target_path)?;

        let remaining_blobs: BTreeSet<&str> =
            self.entries.values().map(OpaqueBlobName::as_str).collect();
        let mut seen_unreferenced = BTreeSet::new();
        let mut unreferenced_blobs = Vec::new();
        for (_, blob) in &deleted_files {
            if !remaining_blobs.contains(blob.as_str()) && seen_unreferenced.insert(blob.as_str()) {
                unreferenced_blobs.push(blob.clone());
            }
        }

        let mut deleted_folders = Vec::with_capacity(1 + descendant_folders.len());
        deleted_folders.push(target_path.to_owned());
        deleted_folders.extend(descendant_folders);

        Ok(ManifestDeleteResult {
            deleted_path: target_path.to_owned(),
            deleted_files,
            deleted_folders,
            unreferenced_blobs,
        })
    }

    /// Validates and records a [`WrappedWorkspaceKeyLink`] in `self.key_chain`, deduplicating
    /// by `(parent_wk_version, wrapped_wk_version)` and enforcing `MAX_WORKSPACE_KEY_CHAIN_LINKS`.
    pub fn record_wkek_link(&mut self, link: WrappedWorkspaceKeyLink) -> Result<(), CryptoError> {
        link.validate()?;
        if link.workspace_id != self.workspace_id.as_str() {
            return Err(CryptoError::InvalidMetadata(format!(
                "key_chain link workspace_id `{}` does not match manifest workspace_id `{}`",
                link.workspace_id, self.workspace_id
            )));
        }
        if let Some(existing) = self.key_chain.iter_mut().find(|existing| {
            existing.parent_wk_version == link.parent_wk_version
                && existing.wrapped_wk_version == link.wrapped_wk_version
        }) {
            existing.zeroize();
            *existing = link;
            return Ok(());
        }
        if self.key_chain.len() >= MAX_WORKSPACE_KEY_CHAIN_LINKS {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest key_chain exceeds maximum allowed links ({MAX_WORKSPACE_KEY_CHAIN_LINKS})"
            )));
        }
        self.key_chain.push(link);
        Ok(())
    }

    /// Increments `revision` monotonically and updates `modified_at`.
    pub fn bump_revision(&mut self, modified_at: DateTime<Utc>) -> Result<(), CryptoError> {
        if modified_at < self.created_at {
            return Err(CryptoError::InvalidMetadata(
                "workspace manifest modified_at timestamp precedes created_at".to_owned(),
            ));
        }
        self.revision = self.revision.checked_add(1).ok_or_else(|| {
            CryptoError::InvalidMetadata("workspace manifest revision overflow".to_owned())
        })?;
        self.modified_at = modified_at;
        Ok(())
    }

    /// Immediately scrubs all sensitive fields, timestamps, entries, folders, custom attributes,
    /// and key chain links.
    pub fn purge(&mut self) {
        self.zeroize();
    }

    /// Returns `true` if [`WorkspaceManifest::purge`] or [`Zeroize::zeroize`] has scrubbed
    /// all sensitive fields of this manifest.
    #[must_use]
    pub fn is_purged(&self) -> bool {
        self.display_name.is_empty()
            && self.revision == 0
            && self.entries.is_empty()
            && self.folders.is_empty()
            && self.custom_attributes.is_empty()
            && self.key_chain.is_empty()
    }
}

impl Zeroize for WorkspaceManifest {
    fn zeroize(&mut self) {
        self.display_name.zeroize();
        self.revision.zeroize();
        self.created_at = DateTime::UNIX_EPOCH;
        self.modified_at = DateTime::UNIX_EPOCH;
        while let Some((mut path, mut blob)) = self.entries.pop_first() {
            path.zeroize();
            blob.0.zeroize();
        }
        while let Some(mut folder) = self.folders.pop_first() {
            folder.zeroize();
        }
        while let Some((mut key, mut val)) = self.custom_attributes.pop_first() {
            key.zeroize();
            val.zeroize();
        }
        while let Some(mut link) = self.key_chain.pop() {
            link.zeroize();
        }
    }
}

impl Drop for WorkspaceManifest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WorkspaceManifest {}

impl Purgeable for WorkspaceManifest {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl fmt::Debug for WorkspaceManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceManifest")
            .field("workspace_id", &self.workspace_id)
            .field("display_name", &"[REDACTED]")
            .field("revision", &self.revision)
            .field("created_at", &self.created_at)
            .field("modified_at", &self.modified_at)
            .field("entries_count", &self.entries.len())
            .field("folders_count", &self.folders.len())
            .field("custom_attributes_count", &self.custom_attributes.len())
            .field("key_chain_count", &self.key_chain.len())
            .finish()
    }
}

/// AEAD-encrypted client-side workspace manifest bound to an opaque [`WorkspaceId`].
///
/// The owning [`WorkspaceId`] is authenticated in AEAD Associated Data (AAD) and verified
/// against the embedded manifest `workspace_id`, preventing cross-workspace manifest
/// substitution or transplant attacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedWorkspaceManifest {
    /// Version of the encrypted workspace manifest schema ([`WORKSPACE_MANIFEST_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Opaque authenticated ciphertext bytes representing block-padded serialized workspace manifest.
    pub ciphertext: Vec<u8>,
}

impl EncryptedWorkspaceManifest {
    /// Validates, block-pads directly inside a page-isolated, core-dump-excluded
    /// [`SecretBuffer`] (`MemoryLockPolicy::NoLock`), and AEAD-encrypts `manifest`,
    /// binding `workspace_id` and `context_aad` into AEAD AAD.
    pub fn seal(
        workspace_id: &WorkspaceId,
        manifest: &WorkspaceManifest,
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        context_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        if &manifest.workspace_id != workspace_id {
            return Err(CryptoError::InvalidMetadata(
                "workspace manifest workspace_id does not match target WorkspaceId".to_owned(),
            ));
        }
        manifest.validate()?;
        let padded = serialize_and_pad_workspace_manifest(manifest, BULK_PAYLOAD_LOCK_POLICY)?;
        let aad = build_workspace_manifest_aad(
            WORKSPACE_MANIFEST_SCHEMA_VERSION,
            workspace_id,
            context_aad,
        );
        let ciphertext = encrypt_bytes(cipher_suite, key, &aad, padded.as_slice())?;
        if ciphertext.len() > MAX_ENCRYPTED_WORKSPACE_MANIFEST_LEN {
            return Err(CryptoError::InvalidMetadata(
                "encrypted workspace manifest ciphertext exceeds maximum frame size".to_owned(),
            ));
        }
        Ok(Self {
            schema_version: WORKSPACE_MANIFEST_SCHEMA_VERSION,
            ciphertext,
        })
    }

    /// Authenticates, decrypts into a page-isolated, core-dump-excluded
    /// [`ZeroizingPlaintext`] ([`SecretBuffer`]), unpads, and validates the
    /// [`WorkspaceManifest`] bound to `workspace_id` and `context_aad`.
    pub fn open(
        &self,
        workspace_id: &WorkspaceId,
        key: &PayloadKey,
        context_aad: &[u8],
    ) -> Result<WorkspaceManifest, CryptoError> {
        if self.schema_version != WORKSPACE_MANIFEST_SCHEMA_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported encrypted workspace manifest schema version {}",
                self.schema_version
            )));
        }
        if self.ciphertext.is_empty()
            || self.ciphertext.len() > MAX_ENCRYPTED_WORKSPACE_MANIFEST_LEN
        {
            return Err(CryptoError::InvalidMetadata(
                "encrypted workspace manifest ciphertext length outside permitted bounds"
                    .to_owned(),
            ));
        }
        let aad = build_workspace_manifest_aad(self.schema_version, workspace_id, context_aad);
        let decrypted = decrypt_bytes(key, &aad, &self.ciphertext)?;
        let manifest = unpad_and_deserialize_workspace_manifest(decrypted.as_slice())?;
        if &manifest.workspace_id != workspace_id {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(manifest)
    }

    /// Serializes [`EncryptedWorkspaceManifest`] into its wire framing:
    /// `[magic: "VWSM"][schema_version: u16 BE][ciphertext_len: u32 BE][ciphertext]`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.ciphertext.len() > MAX_ENCRYPTED_WORKSPACE_MANIFEST_LEN {
            return Err(CryptoError::InvalidMetadata(
                "encrypted workspace manifest ciphertext exceeds maximum frame size".to_owned(),
            ));
        }
        let ct_len = u32::try_from(self.ciphertext.len()).map_err(|_| {
            CryptoError::InvalidMetadata(
                "encrypted workspace manifest length overflows u32".to_owned(),
            )
        })?;
        let mut out = Vec::with_capacity(10 + self.ciphertext.len());
        out.extend_from_slice(&WORKSPACE_MANIFEST_MAGIC);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Parses [`EncryptedWorkspaceManifest`] from its wire framing and ensures no trailing bytes remain.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < 4 {
            return Err(CryptoError::TruncatedStream);
        }
        if bytes[0..4] != WORKSPACE_MANIFEST_MAGIC {
            return Err(CryptoError::MalformedStream(
                "workspace manifest magic mismatch (expected `VWSM`)".to_owned(),
            ));
        }
        if bytes.len() < 10 {
            return Err(CryptoError::TruncatedStream);
        }

        let schema_version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if schema_version != WORKSPACE_MANIFEST_SCHEMA_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported encrypted workspace manifest schema version {schema_version}"
            )));
        }

        let ct_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        let ct_len_usize = usize::try_from(ct_len).map_err(|_| {
            CryptoError::MalformedStream("workspace manifest length overflows usize".to_owned())
        })?;
        if ct_len_usize == 0 || ct_len_usize > MAX_ENCRYPTED_WORKSPACE_MANIFEST_LEN {
            return Err(CryptoError::MalformedStream(format!(
                "invalid encrypted workspace manifest ciphertext length {ct_len_usize}"
            )));
        }

        let total = 10 + ct_len_usize;
        if bytes.len() < total {
            return Err(CryptoError::TruncatedStream);
        }
        if bytes.len() > total {
            return Err(CryptoError::MalformedStream(
                "unexpected trailing bytes after encrypted workspace manifest frame".to_owned(),
            ));
        }

        Ok(Self {
            schema_version,
            ciphertext: bytes[10..total].to_vec(),
        })
    }
}

/// Complete zero-knowledge storage object pairing an opaque [`WorkspaceId`] and
/// [`OpaqueBlobName`] with an atomic binary payload (`application/octet-stream`) containing
/// both the AEAD-encrypted metadata header and the chunked AEAD-encrypted document stream.
///
/// Both the metadata header and the payload stream bind `workspace_id` and `blob_name` in
/// their AAD so an untrusted storage provider cannot swap blob names, transplant blobs
/// across workspaces, or splice headers across documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlob {
    /// Opaque workspace storage partition identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: WorkspaceId,
    /// Opaque storage identifier (`blob_<uuid-v4>` or `blob_<64-hex>`).
    pub blob_name: OpaqueBlobName,
    /// Self-contained encrypted wire bytes (`VBLB` header + [`EncryptedMetadata`] + AEAD stream).
    pub bytes: Vec<u8>,
}

impl SealedBlob {
    /// Returns the canonical workspace-partitioned opaque storage path (`<workspace-id>/<blob-id>`).
    #[must_use]
    pub fn storage_path(&self) -> String {
        format!("{}/{}", self.workspace_id, self.blob_name)
    }

    /// Seals `metadata` and `plaintext` into a [`SealedBlob`] scoped to `workspace_id` with
    /// a freshly generated random `UUIDv4` [`OpaqueBlobName`].
    pub fn seal_random(
        workspace_id: WorkspaceId,
        metadata: &DocumentMetadata,
        plaintext: &[u8],
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::seal_with_name(
            workspace_id,
            OpaqueBlobName::random(),
            metadata,
            plaintext,
            cipher_suite,
            key,
            external_aad,
            DEFAULT_CHUNK_SIZE,
        )
    }

    /// Seals `metadata` and `plaintext` into a [`SealedBlob`] using a workspace-scoped
    /// keyed-hash [`OpaqueBlobName`] derived from
    /// `(naming_key, workspace_id, metadata.virtual_path, metadata.version)`.
    pub fn seal_keyed(
        workspace_id: WorkspaceId,
        naming_key: &BlobNamingKey,
        metadata: &DocumentMetadata,
        plaintext: &[u8],
        cipher_suite: CipherSuite,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<Self, CryptoError> {
        metadata.validate()?;
        let blob_name = OpaqueBlobName::derive_for_workspace_document(
            naming_key,
            &workspace_id,
            &metadata.virtual_path,
            metadata.version,
        )?;
        Self::seal_with_name(
            workspace_id,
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
    /// [`WorkspaceId`], [`OpaqueBlobName`], and `chunk_size`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_with_name(
        workspace_id: WorkspaceId,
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
            &workspace_id,
            &blob_name,
            metadata,
            cipher_suite,
            key,
            external_aad,
            chunk_size,
            Cursor::new(plaintext),
            &mut bytes,
        )?;
        Ok(Self {
            workspace_id,
            blob_name,
            bytes,
        })
    }

    /// Authenticates and decrypts ONLY the [`DocumentMetadata`] header from this blob
    /// without decrypting the document payload stream.
    pub fn open_metadata(
        &self,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<DocumentMetadata, CryptoError> {
        decrypt_sealed_blob_metadata(
            &self.workspace_id,
            &self.blob_name,
            key,
            external_aad,
            Cursor::new(&self.bytes),
        )
    }

    /// Authenticates and decrypts both the [`DocumentMetadata`] manifest and the
    /// page-isolated, core-dump-excluded [`ZeroizingPlaintext`] ([`SecretBuffer`]) payload
    /// bound to `self.workspace_id` and `self.blob_name` in a single `1.0x` allocation without
    /// staging plaintext in an unpinned `Vec<u8>`.
    pub fn open(
        &self,
        key: &PayloadKey,
        external_aad: &[u8],
    ) -> Result<(DocumentMetadata, ZeroizingPlaintext), CryptoError> {
        let mut cursor = Cursor::new(&self.bytes);
        let (version, enc_meta, meta_digest) = read_sealed_blob_metadata_frame(&mut cursor)?;
        let meta_aad =
            build_sealed_blob_meta_aad(version, &self.workspace_id, &self.blob_name, external_aad);
        let body_aad = build_sealed_blob_body_aad(
            version,
            &self.workspace_id,
            &self.blob_name,
            &meta_digest,
            external_aad,
        );

        let metadata = enc_meta.open(&self.workspace_id, key, &meta_aad)?;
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
/// binding `workspace_id`, `blob_name`, `external_aad`, and `SHA-256(meta_wire)` so neither
/// workspaces, blob names, nor cross-revision metadata/body frames can be swapped or spliced.
#[allow(clippy::too_many_arguments)]
pub fn seal_blob_stream<R: Read, W: Write>(
    workspace_id: &WorkspaceId,
    blob_name: &OpaqueBlobName,
    metadata: &DocumentMetadata,
    cipher_suite: CipherSuite,
    key: &PayloadKey,
    external_aad: &[u8],
    chunk_size: usize,
    reader: R,
    mut writer: W,
) -> Result<(), CryptoError> {
    let meta_aad =
        build_sealed_blob_meta_aad(SEALED_BLOB_VERSION, workspace_id, blob_name, external_aad);
    let enc_meta = EncryptedMetadata::seal(workspace_id, metadata, cipher_suite, key, &meta_aad)?;
    let meta_wire = enc_meta.to_bytes()?;
    let meta_wire_len = u32::try_from(meta_wire.len()).map_err(|_| {
        CryptoError::InvalidMetadata("encrypted metadata wire frame overflows u32".to_owned())
    })?;

    let meta_digest: [u8; 32] = Sha256::digest(&meta_wire).into();
    let body_aad = build_sealed_blob_body_aad(
        SEALED_BLOB_VERSION,
        workspace_id,
        blob_name,
        &meta_digest,
        external_aad,
    );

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
    workspace_id: &WorkspaceId,
    blob_name: &OpaqueBlobName,
    key: &PayloadKey,
    external_aad: &[u8],
    mut reader: R,
) -> Result<DocumentMetadata, CryptoError> {
    let (version, enc_meta, _meta_digest) = read_sealed_blob_metadata_frame(&mut reader)?;
    let meta_aad = build_sealed_blob_meta_aad(version, workspace_id, blob_name, external_aad);
    enc_meta.open(workspace_id, key, &meta_aad)
}

/// Authenticates and decrypts an entire `VBLB` blob stream, returning the verified
/// [`DocumentMetadata`] manifest and streaming verified payload bytes into `writer`.
pub fn open_blob_stream<R: Read, W: Write>(
    workspace_id: &WorkspaceId,
    blob_name: &OpaqueBlobName,
    key: &PayloadKey,
    external_aad: &[u8],
    mut reader: R,
    writer: W,
) -> Result<DocumentMetadata, CryptoError> {
    let (version, enc_meta, meta_digest) = read_sealed_blob_metadata_frame(&mut reader)?;
    let meta_aad = build_sealed_blob_meta_aad(version, workspace_id, blob_name, external_aad);
    let body_aad =
        build_sealed_blob_body_aad(version, workspace_id, blob_name, &meta_digest, external_aad);

    let metadata = enc_meta.open(workspace_id, key, &meta_aad)?;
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

fn read_u16_be(cursor: &mut &[u8]) -> Result<u16, CryptoError> {
    let b = read_exact_slice(cursor, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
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
    let attr_count_usize = usize::try_from(attr_count).map_err(|_| {
        CryptoError::MalformedStream("document metadata attr_count overflows usize".to_owned())
    })?;
    if attr_count_usize > MAX_CUSTOM_ATTRIBUTES {
        return Err(CryptoError::MalformedStream(format!(
            "document metadata custom attribute count ({attr_count_usize}) exceeds maximum ({MAX_CUSTOM_ATTRIBUTES})"
        )));
    }
    for _ in 0..attr_count_usize {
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

    // Encode directly into one page-isolated, zero-initialized SecretBuffer (zero Vec reallocations).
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

const INNER_WORKSPACE_MANIFEST_VERSION_V1: u8 = 1;
const INNER_WORKSPACE_MANIFEST_VERSION_V2: u8 = 2;
const INNER_WORKSPACE_MANIFEST_VERSION_V3: u8 = 3;
// format_version (2) + parent_wk_version (4) + wrapped_wk_version (4) + wrap_cipher_suite (1)
// + nonce (12) + wrapped_wk_ciphertext (32 + 16)
const ENCODED_KEY_CHAIN_LINK_LEN: usize = 2 + 4 + 4 + 1 + NONCE_LEN + KEY_LEN + TAG_LEN;

fn unpad_from_block(padded: &[u8]) -> Result<&[u8], CryptoError> {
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

    Ok(&padded[4..end])
}

fn unpad_and_deserialize_metadata(padded: &[u8]) -> Result<DocumentMetadata, CryptoError> {
    let inner = unpad_from_block(padded)?;
    decode_metadata_binary(inner)
}

fn encoded_workspace_manifest_binary_len(
    manifest: &WorkspaceManifest,
) -> Result<usize, CryptoError> {
    let mut total = 1usize; // INNER_WORKSPACE_MANIFEST_VERSION_V1, V2, or V3
    for field in [
        manifest.workspace_id.as_str(),
        manifest.display_name.as_str(),
    ] {
        total = total
            .checked_add(encoded_len_prefixed_str(field)?)
            .ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "serialized workspace manifest length overflow".to_owned(),
                )
            })?;
    }
    // revision (8) + created_at (8 + 4) + modified_at (8 + 4) + entry_count (4) + attr_count (4)
    total = total.checked_add(8 + 12 + 12 + 4 + 4).ok_or_else(|| {
        CryptoError::InvalidMetadata("serialized workspace manifest length overflow".to_owned())
    })?;

    let _ = u32::try_from(manifest.entries.len()).map_err(|_| {
        CryptoError::InvalidMetadata("workspace manifest entry count overflows u32".to_owned())
    })?;
    for (virtual_path, blob_name) in &manifest.entries {
        let path_len = encoded_len_prefixed_str(virtual_path)?;
        let blob_len = encoded_len_prefixed_str(blob_name.as_str())?;
        total = total
            .checked_add(path_len)
            .and_then(|n| n.checked_add(blob_len))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "serialized workspace manifest length overflow".to_owned(),
                )
            })?;
    }

    let _ = u32::try_from(manifest.custom_attributes.len()).map_err(|_| {
        CryptoError::InvalidMetadata("workspace custom_attributes count overflows u32".to_owned())
    })?;
    for (key, val) in &manifest.custom_attributes {
        let key_len = encoded_len_prefixed_str(key)?;
        let val_len = encoded_len_prefixed_str(val)?;
        total = total
            .checked_add(key_len)
            .and_then(|n| n.checked_add(val_len))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "serialized workspace manifest length overflow".to_owned(),
                )
            })?;
    }

    let has_folders = !manifest.folders.is_empty();
    let include_key_chain = has_folders || !manifest.key_chain.is_empty();

    if include_key_chain {
        if manifest.key_chain.len() > MAX_WORKSPACE_KEY_CHAIN_LINKS {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest key_chain exceeds maximum allowed links ({MAX_WORKSPACE_KEY_CHAIN_LINKS})"
            )));
        }
        let chain_bytes = manifest
            .key_chain
            .len()
            .checked_mul(ENCODED_KEY_CHAIN_LINK_LEN)
            .and_then(|n| n.checked_add(4))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "serialized workspace manifest key_chain length overflow".to_owned(),
                )
            })?;
        total = total.checked_add(chain_bytes).ok_or_else(|| {
            CryptoError::InvalidMetadata("serialized workspace manifest length overflow".to_owned())
        })?;
    }

    if has_folders {
        if manifest.folders.len() > MAX_WORKSPACE_MANIFEST_FOLDERS {
            return Err(CryptoError::InvalidMetadata(format!(
                "workspace manifest folders count ({}) exceeds maximum ({MAX_WORKSPACE_MANIFEST_FOLDERS})",
                manifest.folders.len()
            )));
        }
        let _ = u32::try_from(manifest.folders.len()).map_err(|_| {
            CryptoError::InvalidMetadata("workspace manifest folder count overflows u32".to_owned())
        })?;
        total = total.checked_add(4).ok_or_else(|| {
            CryptoError::InvalidMetadata("serialized workspace manifest length overflow".to_owned())
        })?;
        for folder in &manifest.folders {
            let folder_len = encoded_len_prefixed_str(folder)?;
            total = total.checked_add(folder_len).ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "serialized workspace manifest length overflow".to_owned(),
                )
            })?;
        }
    }

    Ok(total)
}

#[allow(clippy::too_many_lines)]
fn serialize_and_pad_workspace_manifest(
    manifest: &WorkspaceManifest,
    policy: MemoryLockPolicy,
) -> Result<ZeroizingPlaintext, CryptoError> {
    let raw_len = encoded_workspace_manifest_binary_len(manifest)?;
    let payload_len_u32 = u32::try_from(raw_len).map_err(|_| {
        CryptoError::InvalidMetadata("serialized workspace manifest exceeds u32".to_owned())
    })?;

    let unpadded_len = 4usize.checked_add(raw_len).ok_or_else(|| {
        CryptoError::InvalidMetadata("serialized workspace manifest length overflow".to_owned())
    })?;
    let padded_len = unpadded_len
        .div_ceil(METADATA_PADDING_BLOCK)
        .checked_mul(METADATA_PADDING_BLOCK)
        .ok_or_else(|| {
            CryptoError::InvalidMetadata("padded workspace manifest length overflow".to_owned())
        })?;
    if padded_len > MAX_ENCRYPTED_WORKSPACE_MANIFEST_LEN {
        return Err(CryptoError::InvalidMetadata(
            "padded workspace manifest exceeds maximum frame size".to_owned(),
        ));
    }

    // Encode directly into one page-isolated, zero-initialized SecretBuffer (zero Vec reallocations).
    let mut padded = SecretBuffer::zeroed(padded_len, policy)?;
    let dst = padded.as_mut_slice();
    let mut offset = 0usize;

    let inner_version = if !manifest.folders.is_empty() {
        INNER_WORKSPACE_MANIFEST_VERSION_V3
    } else if !manifest.key_chain.is_empty() {
        INNER_WORKSPACE_MANIFEST_VERSION_V2
    } else {
        INNER_WORKSPACE_MANIFEST_VERSION_V1
    };

    write_slice_bytes(dst, &mut offset, &payload_len_u32.to_be_bytes())?;
    write_slice_bytes(dst, &mut offset, &[inner_version])?;
    write_len_prefixed_str_to_slice(dst, &mut offset, manifest.workspace_id.as_str())?;
    write_len_prefixed_str_to_slice(dst, &mut offset, &manifest.display_name)?;
    write_slice_bytes(dst, &mut offset, &manifest.revision.to_be_bytes())?;
    write_slice_bytes(
        dst,
        &mut offset,
        &manifest.created_at.timestamp().to_be_bytes(),
    )?;
    write_slice_bytes(
        dst,
        &mut offset,
        &manifest.created_at.timestamp_subsec_nanos().to_be_bytes(),
    )?;
    write_slice_bytes(
        dst,
        &mut offset,
        &manifest.modified_at.timestamp().to_be_bytes(),
    )?;
    write_slice_bytes(
        dst,
        &mut offset,
        &manifest.modified_at.timestamp_subsec_nanos().to_be_bytes(),
    )?;

    let entry_count = u32::try_from(manifest.entries.len()).map_err(|_| {
        CryptoError::InvalidMetadata("workspace manifest entry count overflows u32".to_owned())
    })?;
    write_slice_bytes(dst, &mut offset, &entry_count.to_be_bytes())?;
    for (virtual_path, blob_name) in &manifest.entries {
        write_len_prefixed_str_to_slice(dst, &mut offset, virtual_path)?;
        write_len_prefixed_str_to_slice(dst, &mut offset, blob_name.as_str())?;
    }

    let attr_count = u32::try_from(manifest.custom_attributes.len()).map_err(|_| {
        CryptoError::InvalidMetadata("workspace custom_attributes count overflows u32".to_owned())
    })?;
    write_slice_bytes(dst, &mut offset, &attr_count.to_be_bytes())?;
    for (key, val) in &manifest.custom_attributes {
        write_len_prefixed_str_to_slice(dst, &mut offset, key)?;
        write_len_prefixed_str_to_slice(dst, &mut offset, val)?;
    }

    if inner_version == INNER_WORKSPACE_MANIFEST_VERSION_V2
        || inner_version == INNER_WORKSPACE_MANIFEST_VERSION_V3
    {
        let link_count = u32::try_from(manifest.key_chain.len()).map_err(|_| {
            CryptoError::InvalidMetadata("workspace key_chain count overflows u32".to_owned())
        })?;
        write_slice_bytes(dst, &mut offset, &link_count.to_be_bytes())?;
        for link in &manifest.key_chain {
            link.validate()?;
            write_slice_bytes(dst, &mut offset, &link.format_version.to_be_bytes())?;
            write_slice_bytes(dst, &mut offset, &link.parent_wk_version.to_be_bytes())?;
            write_slice_bytes(dst, &mut offset, &link.wrapped_wk_version.to_be_bytes())?;
            write_slice_bytes(dst, &mut offset, &[link.wrap_cipher_suite.id()])?;
            write_slice_bytes(dst, &mut offset, &link.nonce)?;
            write_slice_bytes(dst, &mut offset, &link.wrapped_wk_ciphertext)?;
        }
    }

    if inner_version == INNER_WORKSPACE_MANIFEST_VERSION_V3 {
        let folder_count = u32::try_from(manifest.folders.len()).map_err(|_| {
            CryptoError::InvalidMetadata("workspace manifest folder count overflows u32".to_owned())
        })?;
        write_slice_bytes(dst, &mut offset, &folder_count.to_be_bytes())?;
        for folder in &manifest.folders {
            write_len_prefixed_str_to_slice(dst, &mut offset, folder)?;
        }
    }

    debug_assert_eq!(offset, unpadded_len);
    Ok(padded)
}

#[allow(clippy::too_many_lines)]
fn decode_workspace_manifest_binary(mut cursor: &[u8]) -> Result<WorkspaceManifest, CryptoError> {
    let ver = read_exact_slice(&mut cursor, 1)?[0];
    if ver != INNER_WORKSPACE_MANIFEST_VERSION_V1
        && ver != INNER_WORKSPACE_MANIFEST_VERSION_V2
        && ver != INNER_WORKSPACE_MANIFEST_VERSION_V3
    {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported inner workspace manifest encoding v{ver}"
        )));
    }

    let raw_workspace_id = read_len_prefixed_string(&mut cursor)?;
    let workspace_id = WorkspaceId::parse(raw_workspace_id)?;

    // Populate directly inside a `WorkspaceManifest` so its `Drop` implementation scrubs
    // any already-decoded strings if a subsequent field or validation step returns `Err`.
    let mut manifest = WorkspaceManifest {
        workspace_id,
        display_name: String::new(),
        revision: 0,
        created_at: DateTime::UNIX_EPOCH,
        modified_at: DateTime::UNIX_EPOCH,
        entries: BTreeMap::new(),
        folders: BTreeSet::new(),
        custom_attributes: BTreeMap::new(),
        key_chain: Vec::new(),
    };

    manifest.display_name = read_len_prefixed_string(&mut cursor)?;
    manifest.revision = read_u64_be(&mut cursor)?;
    manifest.created_at = read_timestamp_utc(&mut cursor)?;
    manifest.modified_at = read_timestamp_utc(&mut cursor)?;

    let entry_count = read_u32_be(&mut cursor)?;
    let entry_count_usize = usize::try_from(entry_count).map_err(|_| {
        CryptoError::MalformedStream("workspace manifest entry_count overflows usize".to_owned())
    })?;
    if entry_count_usize > MAX_WORKSPACE_MANIFEST_ENTRIES {
        return Err(CryptoError::MalformedStream(format!(
            "workspace manifest entry count ({entry_count_usize}) exceeds maximum ({MAX_WORKSPACE_MANIFEST_ENTRIES})"
        )));
    }
    for _ in 0..entry_count_usize {
        let mut virtual_path = Zeroizing::new(read_len_prefixed_string(&mut cursor)?);
        validate_virtual_path(&virtual_path)?;
        let raw_blob = read_len_prefixed_string(&mut cursor)?;
        let blob_name = OpaqueBlobName::parse(raw_blob)?;
        let owned_path = core::mem::take(&mut *virtual_path);
        if let Some(mut previous) = manifest.entries.insert(owned_path, blob_name) {
            previous.0.zeroize();
            return Err(CryptoError::MalformedStream(
                "duplicate virtual_path in workspace manifest".to_owned(),
            ));
        }
    }

    let attr_count = read_u32_be(&mut cursor)?;
    let attr_count_usize = usize::try_from(attr_count).map_err(|_| {
        CryptoError::MalformedStream("workspace manifest attr_count overflows usize".to_owned())
    })?;
    if attr_count_usize > MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES {
        return Err(CryptoError::MalformedStream(format!(
            "workspace manifest custom attribute count ({attr_count_usize}) exceeds maximum ({MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES})"
        )));
    }
    for _ in 0..attr_count_usize {
        let mut key = Zeroizing::new(read_len_prefixed_string(&mut cursor)?);
        let val = read_len_prefixed_string(&mut cursor)?;
        let owned_key = core::mem::take(&mut *key);
        if let Some(mut previous) = manifest.custom_attributes.insert(owned_key, val) {
            previous.zeroize();
            return Err(CryptoError::MalformedStream(
                "duplicate custom attribute key in workspace manifest".to_owned(),
            ));
        }
    }

    if ver == INNER_WORKSPACE_MANIFEST_VERSION_V2 || ver == INNER_WORKSPACE_MANIFEST_VERSION_V3 {
        let link_count = read_u32_be(&mut cursor)?;
        let link_count_usize = usize::try_from(link_count).map_err(|_| {
            CryptoError::MalformedStream(
                "workspace manifest key_chain count overflows usize".to_owned(),
            )
        })?;
        if link_count_usize > MAX_WORKSPACE_KEY_CHAIN_LINKS {
            return Err(CryptoError::MalformedStream(format!(
                "workspace manifest key_chain count ({link_count_usize}) exceeds maximum ({MAX_WORKSPACE_KEY_CHAIN_LINKS})"
            )));
        }
        let mut seen_pairs = BTreeSet::new();
        manifest.key_chain.reserve(link_count_usize);
        for _ in 0..link_count_usize {
            let format_version = read_u16_be(&mut cursor)?;
            let parent_wk_version = read_u32_be(&mut cursor)?;
            let wrapped_wk_version = read_u32_be(&mut cursor)?;
            let suite_id = read_exact_slice(&mut cursor, 1)?[0];
            let wrap_cipher_suite = CipherSuite::from_id(suite_id).ok_or_else(|| {
                CryptoError::UnsupportedFormat(format!(
                    "unknown cipher suite id {suite_id} in workspace manifest key_chain"
                ))
            })?;
            let nonce = read_exact_slice(&mut cursor, NONCE_LEN)?.to_vec();
            let wrapped_wk_ciphertext = read_exact_slice(&mut cursor, KEY_LEN + TAG_LEN)?.to_vec();
            let link = WrappedWorkspaceKeyLink {
                format_version,
                workspace_id: manifest.workspace_id.as_str().to_owned(),
                parent_wk_version,
                wrapped_wk_version,
                wrap_cipher_suite,
                nonce,
                wrapped_wk_ciphertext,
            };
            link.validate()?;
            if !seen_pairs.insert((link.parent_wk_version, link.wrapped_wk_version)) {
                return Err(CryptoError::MalformedStream(format!(
                    "duplicate WKEK chain link ({} -> {}) in binary workspace manifest",
                    link.parent_wk_version, link.wrapped_wk_version
                )));
            }
            manifest.key_chain.push(link);
        }
    }

    if ver == INNER_WORKSPACE_MANIFEST_VERSION_V3 {
        let folder_count = read_u32_be(&mut cursor)?;
        let folder_count_usize = usize::try_from(folder_count).map_err(|_| {
            CryptoError::MalformedStream(
                "workspace manifest folder_count overflows usize".to_owned(),
            )
        })?;
        if folder_count_usize > MAX_WORKSPACE_MANIFEST_FOLDERS {
            return Err(CryptoError::MalformedStream(format!(
                "workspace manifest folder count ({folder_count_usize}) exceeds maximum ({MAX_WORKSPACE_MANIFEST_FOLDERS})"
            )));
        }
        for _ in 0..folder_count_usize {
            let mut folder_path = Zeroizing::new(read_len_prefixed_string(&mut cursor)?);
            validate_folder_path(&folder_path)?;
            if manifest.folders.contains(folder_path.as_str()) {
                return Err(CryptoError::MalformedStream(
                    "duplicate folder path in workspace manifest".to_owned(),
                ));
            }
            let owned_folder = core::mem::take(&mut *folder_path);
            manifest.folders.insert(owned_folder);
        }
    }

    if !cursor.is_empty() {
        return Err(CryptoError::MalformedStream(
            "unexpected trailing bytes inside binary workspace manifest".to_owned(),
        ));
    }

    manifest.validate()?;
    Ok(manifest)
}

fn unpad_and_deserialize_workspace_manifest(
    padded: &[u8],
) -> Result<WorkspaceManifest, CryptoError> {
    let inner = unpad_from_block(padded)?;
    decode_workspace_manifest_binary(inner)
}

fn build_metadata_aad(
    schema_version: u16,
    workspace_id: &WorkspaceId,
    context_aad: &[u8],
) -> Vec<u8> {
    let ws_bytes = workspace_id.as_str().as_bytes();
    let ws_len = u64::try_from(ws_bytes.len()).unwrap_or(u64::MAX);
    let ctx_len = u64::try_from(context_aad.len()).unwrap_or(u64::MAX);
    let mut aad = Vec::with_capacity(
        METADATA_AAD_DOMAIN.len() + 2 + 8 + ws_bytes.len() + 8 + context_aad.len(),
    );
    aad.extend_from_slice(METADATA_AAD_DOMAIN);
    aad.extend_from_slice(&schema_version.to_be_bytes());
    aad.extend_from_slice(&ws_len.to_be_bytes());
    aad.extend_from_slice(ws_bytes);
    aad.extend_from_slice(&ctx_len.to_be_bytes());
    aad.extend_from_slice(context_aad);
    aad
}

fn build_workspace_manifest_aad(
    schema_version: u16,
    workspace_id: &WorkspaceId,
    context_aad: &[u8],
) -> Vec<u8> {
    let ws_bytes = workspace_id.as_str().as_bytes();
    let ws_len = u64::try_from(ws_bytes.len()).unwrap_or(u64::MAX);
    let ctx_len = u64::try_from(context_aad.len()).unwrap_or(u64::MAX);
    let mut aad = Vec::with_capacity(
        WORKSPACE_MANIFEST_AAD_DOMAIN.len() + 2 + 8 + ws_bytes.len() + 8 + context_aad.len(),
    );
    aad.extend_from_slice(WORKSPACE_MANIFEST_AAD_DOMAIN);
    aad.extend_from_slice(&schema_version.to_be_bytes());
    aad.extend_from_slice(&ws_len.to_be_bytes());
    aad.extend_from_slice(ws_bytes);
    aad.extend_from_slice(&ctx_len.to_be_bytes());
    aad.extend_from_slice(context_aad);
    aad
}

fn build_sealed_blob_meta_aad(
    blob_version: u16,
    workspace_id: &WorkspaceId,
    blob_name: &OpaqueBlobName,
    external_aad: &[u8],
) -> Vec<u8> {
    let ws_bytes = workspace_id.as_str().as_bytes();
    let ws_len = u64::try_from(ws_bytes.len()).unwrap_or(u64::MAX);
    let name_bytes = blob_name.as_str().as_bytes();
    let name_len = u64::try_from(name_bytes.len()).unwrap_or(u64::MAX);
    let ext_len = u64::try_from(external_aad.len()).unwrap_or(u64::MAX);

    let mut aad = Vec::with_capacity(
        SEALED_BLOB_META_DOMAIN.len()
            + 2
            + 8
            + ws_bytes.len()
            + 8
            + name_bytes.len()
            + 8
            + external_aad.len(),
    );
    aad.extend_from_slice(SEALED_BLOB_META_DOMAIN);
    aad.extend_from_slice(&blob_version.to_be_bytes());
    aad.extend_from_slice(&ws_len.to_be_bytes());
    aad.extend_from_slice(ws_bytes);
    aad.extend_from_slice(&name_len.to_be_bytes());
    aad.extend_from_slice(name_bytes);
    aad.extend_from_slice(&ext_len.to_be_bytes());
    aad.extend_from_slice(external_aad);
    aad
}

fn build_sealed_blob_body_aad(
    blob_version: u16,
    workspace_id: &WorkspaceId,
    blob_name: &OpaqueBlobName,
    meta_wire_sha256: &[u8; 32],
    external_aad: &[u8],
) -> Vec<u8> {
    let ws_bytes = workspace_id.as_str().as_bytes();
    let ws_len = u64::try_from(ws_bytes.len()).unwrap_or(u64::MAX);
    let name_bytes = blob_name.as_str().as_bytes();
    let name_len = u64::try_from(name_bytes.len()).unwrap_or(u64::MAX);
    let ext_len = u64::try_from(external_aad.len()).unwrap_or(u64::MAX);

    let mut aad = Vec::with_capacity(
        SEALED_BLOB_BODY_DOMAIN.len()
            + 2
            + 8
            + ws_bytes.len()
            + 8
            + name_bytes.len()
            + 32
            + 8
            + external_aad.len(),
    );
    aad.extend_from_slice(SEALED_BLOB_BODY_DOMAIN);
    aad.extend_from_slice(&blob_version.to_be_bytes());
    aad.extend_from_slice(&ws_len.to_be_bytes());
    aad.extend_from_slice(ws_bytes);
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
    if filename.len() > MAX_ORIGINAL_FILENAME_BYTES {
        return Err(CryptoError::InvalidMetadata(format!(
            "original_filename length ({}) exceeds maximum ({MAX_ORIGINAL_FILENAME_BYTES} bytes)",
            filename.len()
        )));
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
    if path.len() > MAX_VIRTUAL_PATH_BYTES {
        return Err(CryptoError::InvalidMetadata(format!(
            "virtual_path length ({}) exceeds maximum ({MAX_VIRTUAL_PATH_BYTES} bytes)",
            path.len()
        )));
    }
    if path.ends_with('/') || path.contains('\0') || path.contains('\\') {
        return Err(CryptoError::InvalidMetadata(
            "virtual_path must not contain backslashes, NUL bytes, or trailing `/`".to_owned(),
        ));
    }
    let mut segment_count = 0_usize;
    for segment in path[1..].split('/') {
        segment_count = segment_count.saturating_add(1);
        if segment_count > MAX_VIRTUAL_PATH_SEGMENTS {
            return Err(CryptoError::InvalidMetadata(format!(
                "virtual_path segment count exceeds maximum ({MAX_VIRTUAL_PATH_SEGMENTS})"
            )));
        }
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CryptoError::InvalidMetadata(
                "virtual_path must not contain empty, `.`, or `..` segments".to_owned(),
            ));
        }
        if segment.len() > MAX_VIRTUAL_PATH_SEGMENT_BYTES {
            return Err(CryptoError::InvalidMetadata(format!(
                "virtual_path segment length ({}) exceeds maximum ({MAX_VIRTUAL_PATH_SEGMENT_BYTES} bytes)",
                segment.len()
            )));
        }
    }
    Ok(())
}

const fn is_forbidden_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Returns `true` if `value` contains any ASCII/Unicode control character or forbidden
/// Unicode bidirectional/BOM format character (`U+061C`, `U+200E`, `U+200F`,
/// `U+202A..=U+202E`, `U+2066..=U+2069`, `U+FEFF`).
#[must_use]
pub fn contains_forbidden_control_or_bidi(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch.is_control() || is_forbidden_bidi_or_format_char(ch))
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn contains_encoded_traversal_or_separator(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

fn percent_decode_once(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Performs strict, bounded (up to 4 rounds) percent-decoding of a path or segment,
/// failing closed on backslashes, control characters, percent-encoded `.`/`/`/`\`/NUL,
/// invalid UTF-8 sequences, or non-converging nested percent-encoding.
///
/// Error messages never echo decrypted input text.
pub fn decode_percent_strict_bounded(raw: &str) -> Result<String, CryptoError> {
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(CryptoError::InvalidMetadata(
            "path contains forbidden backslash or control characters".to_owned(),
        ));
    }
    if contains_encoded_traversal_or_separator(raw) {
        return Err(CryptoError::InvalidMetadata(
            "path contains forbidden percent-encoded traversal or separator".to_owned(),
        ));
    }
    let mut cur = raw.to_owned();
    let mut converged = false;
    for _ in 0..4 {
        let decoded = percent_decode_once(&cur).ok_or_else(|| {
            CryptoError::InvalidMetadata("path contains invalid UTF-8 percent-encoding".to_owned())
        })?;
        if decoded.contains('\\')
            || decoded.chars().any(char::is_control)
            || contains_encoded_traversal_or_separator(&decoded)
        {
            return Err(CryptoError::InvalidMetadata(
                "decoded path contains forbidden characters or encoded traversal".to_owned(),
            ));
        }
        if decoded == cur {
            converged = true;
            break;
        }
        cur = decoded;
    }
    if !converged {
        let next = percent_decode_once(&cur).ok_or_else(|| {
            CryptoError::InvalidMetadata("path contains invalid UTF-8 percent-encoding".to_owned())
        })?;
        if next != cur || contains_encoded_traversal_or_separator(&next) {
            return Err(CryptoError::InvalidMetadata(
                "path contains excessive nested percent-encoding".to_owned(),
            ));
        }
    }
    Ok(cur)
}

/// Returns `true` if `name` collides with a reserved Veil workspace manifest identifier
/// or internal manifest filename.
#[must_use]
pub fn is_reserved_manifest_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "res_workspace_manifest"
            | "__workspace_manifest__"
            | "res_workspace_manifest.vblob"
            | "__workspace_manifest__.vblob"
            | "manifest.vblob"
            | ".veil-manifest"
            | "__veil_manifest__"
    )
}

/// Returns `true` if `segment` matches a Windows reserved device name whether bare (`CON`),
/// with an extension (`CON.txt`, `NUL.tar.gz`), with an NTFS Alternate Data Stream (`CON:ads`),
/// or with trailing whitespace before `.` or `:` (`CON .txt`).
#[must_use]
pub fn is_windows_reserved_device_name(segment: &str) -> bool {
    let trimmed = segment.trim();
    let base = trimmed
        .split(['.', ':'])
        .next()
        .unwrap_or(trimmed)
        .trim_end();
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a single folder path segment or renamed/created workspace item name.
///
/// Canonical cross-crate validator enforcing:
/// - non-empty, trimmed (`segment == segment.trim()`), UTF-8 length `<= MAX_FOLDER_SEGMENT_BYTES` (200 bytes)
/// - strict bounded percent-decoding rejecting encoded traversal/separators/control/Bidi/reserved forms
/// - no `.` or `..`, no leading `.`, no trailing `.`, no trailing whitespace before `.`, no `/`, `\`, `:`, or NUL
/// - no ASCII/Unicode control characters or Unicode Bidi/BOM format characters
/// - no Windows reserved device names (bare, with extensions, or with `:ads`)
/// - no reserved Veil workspace manifest names
///
/// Error messages never echo decrypted segment text.
pub fn validate_folder_segment(segment: &str) -> Result<(), CryptoError> {
    if segment.is_empty()
        || segment.trim().is_empty()
        || segment != segment.trim()
        || segment.len() > MAX_FOLDER_SEGMENT_BYTES
    {
        return Err(CryptoError::InvalidMetadata(format!(
            "folder segment must be non-empty, trimmed, and <= {MAX_FOLDER_SEGMENT_BYTES} bytes"
        )));
    }
    if contains_forbidden_control_or_bidi(segment) {
        return Err(CryptoError::InvalidMetadata(
            "folder segment contains forbidden control or directional format characters".to_owned(),
        ));
    }
    let decoded = decode_percent_strict_bounded(segment)?;
    let decoded_trimmed = decoded.trim();
    if decoded_trimmed.is_empty()
        || decoded_trimmed == "."
        || decoded_trimmed == ".."
        || decoded_trimmed.starts_with('.')
        || decoded != decoded_trimmed
    {
        return Err(CryptoError::InvalidMetadata(
            "folder segment contains forbidden decoded whitespace, traversal, or leading-dot characters"
                .to_owned(),
        ));
    }
    for candidate in [segment, decoded.as_str()] {
        if candidate.is_empty()
            || candidate == "."
            || candidate == ".."
            || candidate.starts_with('.')
            || candidate.ends_with('.')
            || candidate.trim_end_matches('.').trim_end() != candidate
            || candidate.contains('/')
            || candidate.contains('\\')
            || candidate.contains(':')
            || candidate.contains('\0')
            || contains_forbidden_control_or_bidi(candidate)
        {
            return Err(CryptoError::InvalidMetadata(
                "folder segment contains forbidden traversal, separator, dot, colon, control, or directional format characters"
                    .to_owned(),
            ));
        }
        if is_reserved_manifest_name(candidate) {
            return Err(CryptoError::InvalidMetadata(
                "folder segment uses a reserved workspace manifest name".to_owned(),
            ));
        }
        if is_windows_reserved_device_name(candidate) {
            return Err(CryptoError::InvalidMetadata(
                "folder segment uses a reserved device name".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates a canonical explicit folder path stored in [`WorkspaceManifest::folders`].
///
/// Requires a leading `/`, rejects `"/"` (root is implicit and never stored), forbids trailing
/// `/`, empty segments (`//`), and backslashes, enforces `<= MAX_VIRTUAL_PATH_BYTES` (4096) and
/// `1..=MAX_FOLDER_PATH_SEGMENTS` (64), and validates every segment with
/// [`validate_folder_segment`]. Error messages never echo decrypted path text.
pub fn validate_folder_path(path: &str) -> Result<(), CryptoError> {
    if !path.starts_with('/') || path.len() < 2 {
        return Err(CryptoError::InvalidMetadata(
            "folder path must start with `/` and must not be root".to_owned(),
        ));
    }
    if path.len() > MAX_VIRTUAL_PATH_BYTES {
        return Err(CryptoError::InvalidMetadata(format!(
            "folder path length ({}) exceeds maximum ({MAX_VIRTUAL_PATH_BYTES} bytes)",
            path.len()
        )));
    }
    if path.ends_with('/') || path.contains('\0') || path.contains('\\') {
        return Err(CryptoError::InvalidMetadata(
            "folder path must not contain backslashes, NUL bytes, or trailing `/`".to_owned(),
        ));
    }
    let mut segment_count = 0_usize;
    for segment in path[1..].split('/') {
        segment_count = segment_count.saturating_add(1);
        if segment_count > MAX_FOLDER_PATH_SEGMENTS {
            return Err(CryptoError::InvalidMetadata(format!(
                "folder path segment count exceeds maximum ({MAX_FOLDER_PATH_SEGMENTS})"
            )));
        }
        validate_folder_segment(segment)?;
    }
    Ok(())
}

fn validate_existing_item_path(path: &str) -> Result<(), ManifestMutationError> {
    validate_virtual_path(path).map_err(|_| ManifestMutationError::InvalidPath)
}

fn validate_folder_path_for_mutation(path: &str) -> Result<(), ManifestMutationError> {
    if !path.starts_with('/')
        || path.len() < 2
        || path.len() > MAX_VIRTUAL_PATH_BYTES
        || path.ends_with('/')
        || path.contains('\0')
        || path.contains('\\')
    {
        return Err(ManifestMutationError::InvalidPath);
    }
    let mut segment_count = 0_usize;
    for segment in path[1..].split('/') {
        validate_folder_segment(segment).map_err(|_| ManifestMutationError::InvalidPath)?;
        segment_count = segment_count.saturating_add(1);
    }
    if segment_count > MAX_FOLDER_PATH_SEGMENTS {
        return Err(ManifestMutationError::DepthExceeded);
    }
    Ok(())
}

fn validate_file_path_for_mutation(path: &str) -> Result<(), ManifestMutationError> {
    if !path.starts_with('/')
        || path.len() < 2
        || path.len() > MAX_VIRTUAL_PATH_BYTES
        || path.ends_with('/')
        || path.contains('\0')
        || path.contains('\\')
    {
        return Err(ManifestMutationError::InvalidPath);
    }
    let mut segment_count = 0_usize;
    for segment in path[1..].split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.len() > MAX_VIRTUAL_PATH_SEGMENT_BYTES
        {
            return Err(ManifestMutationError::InvalidPath);
        }
        segment_count = segment_count.saturating_add(1);
    }
    if segment_count > MAX_VIRTUAL_PATH_SEGMENTS {
        return Err(ManifestMutationError::DepthExceeded);
    }
    validate_virtual_path(path).map_err(|_| ManifestMutationError::InvalidPath)
}

fn strict_ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').skip(1).map(|(idx, _)| &path[..idx])
}

fn ancestors_inclusive(path: &str) -> Vec<&str> {
    let mut out: Vec<&str> = strict_ancestors(path).collect();
    out.push(path);
    out
}

fn parent_folder(path: &str) -> Option<&str> {
    path.rfind('/')
        .and_then(|idx| if idx == 0 { None } else { Some(&path[..idx]) })
}

fn leaf_name(path: &str) -> &str {
    path.rfind('/').map_or(path, |idx| &path[idx + 1..])
}

fn is_path_or_descendant(candidate: &str, prefix: &str) -> bool {
    candidate == prefix || is_strict_descendant(candidate, prefix)
}

fn is_strict_descendant(candidate: &str, prefix: &str) -> bool {
    candidate.len() > prefix.len()
        && candidate.starts_with(prefix)
        && candidate.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn rewrite_prefix(path: &str, old_prefix: &str, new_prefix: &str) -> Option<String> {
    if path == old_prefix {
        Some(new_prefix.to_owned())
    } else if is_strict_descendant(path, old_prefix) {
        Some(format!("{new_prefix}{}", &path[old_prefix.len()..]))
    } else {
        None
    }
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
    fn opaque_workspace_ids_leak_zero_plaintext_and_reject_invalid_inputs() {
        let rand_a = WorkspaceId::random();
        let rand_b = WorkspaceId::random();
        assert_ne!(rand_a, rand_b);
        assert!(rand_a.as_str().starts_with(OPAQUE_WORKSPACE_PREFIX));
        assert_eq!(WorkspaceId::parse(rand_a.as_str()).unwrap(), rand_a);
        assert_eq!(rand_a.as_str().parse::<WorkspaceId>().unwrap(), rand_a);
        assert!(!rand_a.as_str().contains('/'));
        assert!(!rand_a.as_str().contains('.'));

        // Use a deterministic naming key so the 4-hex-digit substring check ("2026")
        // below cannot randomly collide with a uniform 256-bit HKDF-SHA256 hex digest.
        let naming_key = BlobNamingKey::from_bytes([0x42; 32]).unwrap();
        let ws_fin =
            WorkspaceId::derive_for_workspace(&naming_key, "org_acme_corp", "Executive_M&A_2026")
                .unwrap();
        let ws_fin_again =
            WorkspaceId::derive_for_workspace(&naming_key, "org_acme_corp", "Executive_M&A_2026")
                .unwrap();
        let ws_hr =
            WorkspaceId::derive_for_workspace(&naming_key, "org_acme_corp", "HR_Payroll").unwrap();
        let ws_other_org =
            WorkspaceId::derive_for_workspace(&naming_key, "org_globex", "Executive_M&A_2026")
                .unwrap();

        assert_eq!(ws_fin, ws_fin_again);
        assert_ne!(ws_fin, ws_hr);
        assert_ne!(ws_fin, ws_other_org);
        assert_eq!(WorkspaceId::parse(ws_fin.as_str()).unwrap(), ws_fin);

        for secret in ["acme", "executive", "m&a", "2026", "payroll", "hr"] {
            assert!(
                !ws_fin.as_str().to_ascii_lowercase().contains(secret),
                "derived workspace id `{ws_fin}` leaked `{secret}`"
            );
            assert!(
                !ws_hr.as_str().to_ascii_lowercase().contains(secret),
                "derived workspace id `{ws_hr}` leaked `{secret}`"
            );
        }

        // Identical document paths across different workspaces derive independent blob names.
        let blob_fin = OpaqueBlobName::derive_for_workspace_document(
            &naming_key,
            &ws_fin,
            "/Board/Strategy.pdf",
            1,
        )
        .unwrap();
        let blob_hr = OpaqueBlobName::derive_for_workspace_document(
            &naming_key,
            &ws_hr,
            "/Board/Strategy.pdf",
            1,
        )
        .unwrap();
        assert_ne!(blob_fin, blob_hr);

        for forbidden in [
            "",
            "Finance",
            "ws_Finance",
            "ws_finance_2026",
            "ws_../escape",
            "blob_550e8400-e29b-41d4-a716-446655440000",
            "ws_UPPERCASE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF01234567",
        ] {
            assert!(
                WorkspaceId::parse(forbidden).is_err(),
                "expected `{forbidden}` to be rejected by WorkspaceId::parse"
            );
        }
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
    fn encrypted_metadata_round_trips_pads_length_redacts_debug_and_binds_workspace_id() {
        let ws_a = WorkspaceId::random();
        let ws_b = WorkspaceId::random();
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
            let sealed = EncryptedMetadata::seal(&ws_a, &meta, suite, &key, aad).unwrap();
            assert_eq!(sealed.schema_version, METADATA_SCHEMA_VERSION);

            let wire = sealed.to_bytes().unwrap();
            let parsed = EncryptedMetadata::from_bytes(&wire).unwrap();
            assert_eq!(parsed, sealed);

            let opened = parsed.open(&ws_a, &key, aad).unwrap();
            assert_eq!(opened, meta);
            assert_eq!(
                opened.content_type(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            );

            // Transplanting encrypted metadata to another workspace must fail AEAD verification.
            assert_eq!(
                parsed.open(&ws_b, &key, aad),
                Err(CryptoError::AuthenticationFailed)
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
            EncryptedMetadata::seal(&ws_a, &short_meta, CipherSuite::Aes256Gcm, &key, aad).unwrap();
        let med_ct =
            EncryptedMetadata::seal(&ws_a, &med_meta, CipherSuite::Aes256Gcm, &key, aad).unwrap();
        assert_eq!(short_ct.ciphertext.len(), med_ct.ciphertext.len());
    }

    #[test]
    fn workspace_manifest_round_trips_hides_plaintext_and_rejects_cross_workspace_transplant() {
        let ws_a = WorkspaceId::random();
        let ws_b = WorkspaceId::random();
        let key = PayloadKey::generate().unwrap();
        let aad = b"manifest-aad";
        let created = Utc.with_ymd_and_hms(2026, 12, 3, 10, 0, 0).unwrap();
        let modified = Utc.with_ymd_and_hms(2026, 12, 3, 11, 30, 0).unwrap();

        let mut manifest = WorkspaceManifest::new(
            ws_a.clone(),
            "Project Titan M&A War Room",
            1,
            created,
            modified,
        )
        .unwrap();
        let blob_a = OpaqueBlobName::random();
        let blob_b = OpaqueBlobName::random();
        manifest
            .record_entry("/Legal/Acquisition_Agreement.pdf", blob_a.clone())
            .unwrap();
        manifest
            .record_entry("/Finance/Valuation_Model.xlsx", blob_b.clone())
            .unwrap();
        manifest
            .custom_attributes
            .insert("department".to_owned(), "Corporate_Development".to_owned());

        // Debug output must redact plaintext display_name and never dump virtual paths.
        let debug_repr = format!("{manifest:?}");
        assert!(debug_repr.contains(ws_a.as_str()));
        assert!(!debug_repr.contains("Project Titan"));
        assert!(!debug_repr.contains("Acquisition_Agreement"));
        assert!(debug_repr.contains("REDACTED"));

        // Sealing with mismatched WorkspaceId must be rejected before encryption.
        assert!(matches!(
            EncryptedWorkspaceManifest::seal(&ws_b, &manifest, CipherSuite::Aes256Gcm, &key, aad),
            Err(CryptoError::InvalidMetadata(_))
        ));

        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let sealed =
                EncryptedWorkspaceManifest::seal(&ws_a, &manifest, suite, &key, aad).unwrap();
            let wire = sealed.to_bytes().unwrap();

            for secret in [
                "Project Titan",
                "War Room",
                "Acquisition_Agreement",
                "Valuation_Model",
                "Corporate_Development",
            ] {
                assert!(
                    !contains_subsequence(&wire, secret.as_bytes()),
                    "encrypted workspace manifest wire bytes leaked `{secret}`"
                );
            }

            let parsed = EncryptedWorkspaceManifest::from_bytes(&wire).unwrap();
            assert_eq!(parsed, sealed);

            let opened = parsed.open(&ws_a, &key, aad).unwrap();
            assert_eq!(opened, manifest);

            // Cross-workspace transplant must fail AEAD authentication even with the SAME key!
            assert_eq!(
                parsed.open(&ws_b, &key, aad),
                Err(CryptoError::AuthenticationFailed)
            );
        }

        // Zeroization must scrub plaintext display name, virtual paths, and attributes.
        let mut scrubbed = manifest;
        scrubbed.zeroize();
        assert_eq!(scrubbed.display_name, "");
        assert_eq!(scrubbed.revision, 0);
        assert!(scrubbed.entries.is_empty());
        assert!(scrubbed.custom_attributes.is_empty());
    }

    #[test]
    fn persisted_sealed_blob_reveals_zero_metadata_or_plaintext_and_prevents_swaps() {
        let naming_key = BlobNamingKey::generate().unwrap();
        let ws_a =
            WorkspaceId::derive_for_workspace(&naming_key, "org_acme", "Executive_Board_2026")
                .unwrap();
        let ws_b = WorkspaceId::derive_for_workspace(&naming_key, "org_acme", "Engineering_Shared")
            .unwrap();
        let key = PayloadKey::generate().unwrap();
        let aad = b"context:v1";
        let meta = sample_metadata();
        let body = b"TOP SECRET MERGER VALUATION: $4.2B ACQUISITION TARGET ACME CORP";

        let blob = SealedBlob::seal_keyed(
            ws_a.clone(),
            &naming_key,
            &meta,
            body,
            CipherSuite::Aes256Gcm,
            &key,
            aad,
        )
        .unwrap();

        assert_eq!(
            blob.storage_path(),
            format!("{}/{}", ws_a.as_str(), blob.blob_name.as_str())
        );

        // Zero-leakage assertions across storage path AND persisted wire bytes!
        let storage_path = blob.storage_path();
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
                !storage_path
                    .to_ascii_lowercase()
                    .contains(&secret_token.to_ascii_lowercase()),
                "blob storage path `{storage_path}` leaked `{secret_token}`"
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
        let swapped_name = SealedBlob {
            workspace_id: ws_a,
            blob_name: OpaqueBlobName::random(),
            bytes: blob.bytes.clone(),
        };
        assert_eq!(
            swapped_name.open_metadata(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            swapped_name.open(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // Transplanting the blob into a different WorkspaceId (even keeping identical blob_name & key!)
        // must fail AEAD verification for both header and payload.
        let transplanted = SealedBlob {
            workspace_id: ws_b,
            blob_name: blob.blob_name.clone(),
            bytes: blob.bytes.clone(),
        };
        assert_eq!(
            transplanted.open_metadata(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            transplanted.open(&key, aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong key or wrong external AAD must fail AEAD verification.
        let wrong_key = PayloadKey::generate().unwrap();
        assert_eq!(
            blob.open(&wrong_key, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            blob.open(&key, b"context:other"),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn metadata_rotation_and_validation_reject_invalid_inputs() {
        let ws_old = WorkspaceId::random();
        let ws_new = WorkspaceId::random();
        let old_key = PayloadKey::generate().unwrap();
        let new_key = PayloadKey::generate().unwrap();
        let mut meta = sample_metadata();

        let sealed_v1 =
            EncryptedMetadata::seal(&ws_old, &meta, CipherSuite::Aes256Gcm, &old_key, b"v1")
                .unwrap();
        let sealed_v2 = sealed_v1
            .rotate(
                &ws_old,
                &old_key,
                b"v1",
                &ws_new,
                CipherSuite::ChaCha20Poly1305,
                &new_key,
                b"v2",
            )
            .unwrap();

        assert!(sealed_v2.open(&ws_new, &old_key, b"v2").is_err());
        assert!(sealed_v2.open(&ws_old, &new_key, b"v2").is_err());
        assert_eq!(sealed_v2.open(&ws_new, &new_key, b"v2").unwrap(), meta);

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

        let workspace_id = WorkspaceId::random();
        let blob_name = OpaqueBlobName::random();
        let key = PayloadKey::generate().unwrap();
        let aad = b"splice-guard";

        let meta_v1 = sample_metadata();
        let mut meta_v2 = meta_v1.clone();
        let later = Utc.with_ymd_and_hms(2026, 12, 4, 8, 0, 0).unwrap();
        meta_v2.record_revision(later, Some(512)).unwrap();

        let blob_v1 = SealedBlob::seal_with_name(
            workspace_id.clone(),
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
            workspace_id.clone(),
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
            workspace_id: workspace_id.clone(),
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
            workspace_id: workspace_id.clone(),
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
            workspace_id.clone(),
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
            workspace_id,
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
        let ws = WorkspaceId::random();
        let key = PayloadKey::generate().unwrap();
        let mut oversized_meta = sample_metadata();
        oversized_meta.custom_attributes.insert(
            "huge_blob".to_owned(),
            "x".repeat(MAX_ENCRYPTED_METADATA_LEN + 1024),
        );

        assert!(matches!(
            EncryptedMetadata::seal(&ws, &oversized_meta, CipherSuite::Aes256Gcm, &key, b"aad"),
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
            unserializable.open(&ws, &key, b"aad"),
            Err(CryptoError::InvalidMetadata(_))
        ));

        let empty_ct = EncryptedMetadata {
            schema_version: METADATA_SCHEMA_VERSION,
            ciphertext: Vec::new(),
        };
        assert!(matches!(
            empty_ct.open(&ws, &key, b"aad"),
            Err(CryptoError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn blob_naming_key_and_document_metadata_integrate_with_purge_registry() {
        use crate::memory::{PurgeReason, PurgeRegistry};

        let registry = PurgeRegistry::new();
        let naming_key = BlobNamingKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
        let payload_key = PayloadKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
        let ws = WorkspaceId::derive_for_workspace(&naming_key, "org_purge", "Pinned_Workspace")
            .unwrap();
        let meta = sample_metadata();
        let body = b"pinned-sealed-blob-document-body-contents";

        let sealed = SealedBlob::seal_keyed(
            ws.clone(),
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

        let now = Utc::now();
        let mut ws_manifest =
            WorkspaceManifest::new(ws.clone(), "Confidential War Room", 1, now, now).unwrap();
        ws_manifest
            .record_entry(&meta.virtual_path, sealed.blob_name.clone())
            .unwrap();
        let sealed_ws = EncryptedWorkspaceManifest::seal(
            &ws,
            &ws_manifest,
            CipherSuite::Aes256Gcm,
            &payload_key,
            b"ws:manifest",
        )
        .unwrap();
        let opened_ws_manifest = sealed_ws.open(&ws, &payload_key, b"ws:manifest").unwrap();
        assert_eq!(opened_ws_manifest, ws_manifest);

        let naming_handle = registry.register_secret(naming_key);
        let meta_handle = registry.register_secret(opened_meta);
        let body_handle = registry.register_secret(opened_body);
        let ws_manifest_handle = registry.register_secret(opened_ws_manifest);

        let report = registry.on_document_transition();
        assert_eq!(report.reason, PurgeReason::DocumentTransition);
        assert_eq!(report.purged_targets, 4);
        assert!(naming_handle.is_purged());
        assert!(meta_handle.is_purged());
        assert!(body_handle.is_purged());
        assert!(ws_manifest_handle.is_purged());

        naming_handle.with_lock(|nk| {
            assert_eq!(nk.try_as_bytes(), Err(CryptoError::SecretPurged));
            assert_eq!(
                WorkspaceId::derive_for_workspace(nk, "org_purge", "Pinned_Workspace"),
                Err(CryptoError::SecretPurged)
            );
            assert_eq!(
                OpaqueBlobName::derive_for_document(nk, "/Finance/2026/Budget.xlsx", 1),
                Err(CryptoError::SecretPurged)
            );
            assert_eq!(
                OpaqueBlobName::derive_for_workspace_document(
                    nk,
                    &ws,
                    "/Finance/2026/Budget.xlsx",
                    1
                ),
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
        ws_manifest_handle.with_lock(|wm| {
            assert!(wm.is_purged());
            assert_eq!(wm.display_name, "");
            assert!(wm.entries.is_empty());
        });
    }

    proptest! {
        #[test]
        fn prop_metadata_and_blob_zero_leakage_and_roundtrip(
            ws_label in "[a-zA-Z0-9_-]{5,18}",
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
            let ws_a = WorkspaceId::derive_for_workspace(&naming_key, "org_prop", &ws_label).unwrap();
            let ws_b = WorkspaceId::random();
            let aad = b"prop-aad";

            let sealed = SealedBlob::seal_keyed(
                ws_a.clone(),
                &naming_key,
                &meta,
                &payload,
                suite,
                &payload_key,
                aad,
            ).unwrap();

            // Opaque workspace & blob names must never leak plaintext workspace label, filename, or `.`/`/`.
            prop_assert!(!ws_a.as_str().contains('.'));
            prop_assert!(!ws_a.as_str().contains('/'));
            prop_assert!(!ws_a.as_str().to_ascii_lowercase().contains(&ws_label.to_ascii_lowercase()));
            prop_assert!(!sealed.blob_name.as_str().contains('.'));
            prop_assert!(!sealed.blob_name.as_str().contains('/'));
            prop_assert!(!contains_subsequence(&sealed.bytes, virtual_path.as_bytes()));
            prop_assert!(!contains_subsequence(&sealed.bytes, filename.as_bytes()));

            let (recovered_meta, recovered_payload) = sealed.open(&payload_key, aad).unwrap();
            prop_assert_eq!(recovered_meta, meta);
            prop_assert_eq!(recovered_payload.as_slice(), payload.as_slice());

            // Cross-workspace transplant must always fail authentication.
            let transplanted = SealedBlob {
                workspace_id: ws_b,
                blob_name: sealed.blob_name,
                bytes: sealed.bytes,
            };
            prop_assert_eq!(
                transplanted.open(&payload_key, aad),
                Err(CryptoError::AuthenticationFailed)
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_manifest_key_chain_v1_compat_v2_round_trip_and_zeroization() {
        use crate::envelope::{
            WorkspaceWrappedDek, WrappedWorkspaceKeyLink, generate_symmetric_key,
            resolve_workspace_key_version,
        };

        let policy = MemoryLockPolicy::BestEffort;
        let ws_id = WorkspaceId::random();
        let now = Utc::now();

        // Empty key_chain encodes with INNER_WORKSPACE_MANIFEST_VERSION_V1.
        let v1_manifest = WorkspaceManifest::new(ws_id.clone(), "Team Alpha", 1, now, now).unwrap();
        let v1_padded = serialize_and_pad_workspace_manifest(&v1_manifest, policy).unwrap();
        assert_eq!(v1_padded.as_slice()[4], INNER_WORKSPACE_MANIFEST_VERSION_V1);
        let decoded_v1 = unpad_and_deserialize_workspace_manifest(v1_padded.as_slice()).unwrap();
        assert_eq!(decoded_v1, v1_manifest);
        assert_eq!(decoded_v1.key_chain.len(), 0);

        // Multi-hop WKEK chain v1 -> v2 -> v3 encodes as v2 and resolves seamlessly.
        let wk1 = generate_symmetric_key(policy).unwrap();
        let wk2 = generate_symmetric_key(policy).unwrap();
        let wk3 = generate_symmetric_key(policy).unwrap();
        let doc_dek = generate_symmetric_key(policy).unwrap();

        let wrapped_dek_v1 = WorkspaceWrappedDek::wrap(
            &doc_dek,
            &wk1,
            ws_id.as_str(),
            "res_doc_old",
            CipherSuite::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305,
            1,
            1,
        )
        .unwrap();

        let link_2_1 =
            WrappedWorkspaceKeyLink::wrap(&wk1, &wk2, ws_id.as_str(), 1, 2, CipherSuite::Aes256Gcm)
                .unwrap();
        let link_3_2 = WrappedWorkspaceKeyLink::wrap(
            &wk2,
            &wk3,
            ws_id.as_str(),
            2,
            3,
            CipherSuite::ChaCha20Poly1305,
        )
        .unwrap();

        let mut v2_manifest =
            WorkspaceManifest::new(ws_id.clone(), "Team Alpha", 3, now, now).unwrap();
        v2_manifest.record_wkek_link(link_2_1.clone()).unwrap();
        v2_manifest.record_wkek_link(link_3_2).unwrap();
        // Recording same (parent, wrapped) pair replaces cleanly rather than duplicating.
        v2_manifest.record_wkek_link(link_2_1).unwrap();
        assert_eq!(v2_manifest.key_chain.len(), 2);

        // Cross-workspace link is rejected.
        let foreign_ws = WorkspaceId::random();
        let foreign_link = WrappedWorkspaceKeyLink::wrap(
            &wk1,
            &wk2,
            foreign_ws.as_str(),
            1,
            2,
            CipherSuite::Aes256Gcm,
        )
        .unwrap();
        assert!(matches!(
            v2_manifest.record_wkek_link(foreign_link),
            Err(CryptoError::InvalidMetadata(_))
        ));

        let v2_padded = serialize_and_pad_workspace_manifest(&v2_manifest, policy).unwrap();
        assert_eq!(v2_padded.as_slice()[4], INNER_WORKSPACE_MANIFEST_VERSION_V2);

        let wk3_payload_key = PayloadKey::from_secret_buffer(wk3.try_clone().unwrap()).unwrap();
        let sealed = EncryptedWorkspaceManifest::seal(
            &ws_id,
            &v2_manifest,
            CipherSuite::Aes256Gcm,
            &wk3_payload_key,
            b"manifest-aad",
        )
        .unwrap();
        let wire = sealed.to_bytes().unwrap();
        let parsed = EncryptedWorkspaceManifest::from_bytes(&wire).unwrap();
        let mut opened = parsed
            .open(&ws_id, &wk3_payload_key, b"manifest-aad")
            .unwrap();
        assert_eq!(opened, v2_manifest);

        // Remaining teammate holding WKEK v3 resolves WKEK v1 and unwraps old DEK.
        let resolved_wk1 =
            resolve_workspace_key_version(&wk3, 3, 1, ws_id.as_str(), &opened.key_chain, policy)
                .unwrap();
        let recovered_dek = wrapped_dek_v1
            .unwrap_expected(&resolved_wk1, ws_id.as_str(), "res_doc_old", 1, 1, policy)
            .unwrap();
        assert_eq!(recovered_dek, doc_dek);

        // Redacted Debug shows count without leaking display_name or ciphertext bytes.
        let dbg_out = format!("{opened:?}");
        assert!(dbg_out.contains("key_chain_count: 2"));
        assert!(!dbg_out.contains("Team Alpha"));

        // Duplicate pairs in manifest fail validate().
        let mut dup_manifest = opened.clone();
        dup_manifest.key_chain.push(opened.key_chain[0].clone());
        assert!(matches!(
            dup_manifest.validate(),
            Err(CryptoError::InvalidMetadata(_))
        ));

        // Purge scrubs key_chain and marks manifest purged.
        assert!(!opened.is_purged());
        opened.purge();
        assert!(opened.is_purged());
        assert_eq!(opened.key_chain.len(), 0);
    }

    #[test]
    fn virtual_path_rejects_excessive_length_segments_and_segment_bytes() {
        // Exact segment count boundary accepted; +1 rejected.
        let max_segs_path = format!(
            "/{}",
            (0..MAX_VIRTUAL_PATH_SEGMENTS)
                .map(|i| format!("s{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        assert!(validate_virtual_path(&max_segs_path).is_ok());

        let too_many_segs = format!("{max_segs_path}/extra");
        assert!(matches!(
            validate_virtual_path(&too_many_segs),
            Err(CryptoError::InvalidMetadata(_))
        ));

        // Exact segment byte length accepted; +1 rejected.
        let max_seg = "a".repeat(MAX_VIRTUAL_PATH_SEGMENT_BYTES);
        assert!(validate_virtual_path(&format!("/{max_seg}")).is_ok());
        assert!(validate_filename(&max_seg).is_ok());

        let over_seg = "a".repeat(MAX_VIRTUAL_PATH_SEGMENT_BYTES + 1);
        assert!(matches!(
            validate_virtual_path(&format!("/{over_seg}")),
            Err(CryptoError::InvalidMetadata(_))
        ));
        assert!(matches!(
            validate_filename(&over_seg),
            Err(CryptoError::InvalidMetadata(_))
        ));

        // Total virtual_path byte ceiling: 20 segments of 210 bytes = 4220 > 4096 -> rejected.
        let long_path = format!(
            "/{}",
            (0..20)
                .map(|_| "x".repeat(210))
                .collect::<Vec<_>>()
                .join("/")
        );
        assert!(long_path.len() > MAX_VIRTUAL_PATH_BYTES);
        assert!(matches!(
            validate_virtual_path(&long_path),
            Err(CryptoError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn workspace_manifest_rejects_excessive_entries_and_custom_attributes_on_validate_and_decode() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();

        // Forged binary workspace manifest claiming MAX_WORKSPACE_MANIFEST_ENTRIES + 1 fails
        // immediately before allocating entries.
        let mut forged = Vec::new();
        forged.push(INNER_WORKSPACE_MANIFEST_VERSION_V1);
        let ws_bytes = ws_id.as_str().as_bytes();
        forged.extend_from_slice(&u32::try_from(ws_bytes.len()).unwrap().to_be_bytes());
        forged.extend_from_slice(ws_bytes);
        let name = b"Forged";
        forged.extend_from_slice(&u32::try_from(name.len()).unwrap().to_be_bytes());
        forged.extend_from_slice(name);
        forged.extend_from_slice(&1u64.to_be_bytes()); // revision
        forged.extend_from_slice(&now.timestamp().to_be_bytes());
        forged.extend_from_slice(&now.timestamp_subsec_nanos().to_be_bytes());
        forged.extend_from_slice(&now.timestamp().to_be_bytes());
        forged.extend_from_slice(&now.timestamp_subsec_nanos().to_be_bytes());
        forged.extend_from_slice(
            &u32::try_from(MAX_WORKSPACE_MANIFEST_ENTRIES + 1)
                .unwrap()
                .to_be_bytes(),
        );
        let err = decode_workspace_manifest_binary(&forged).unwrap_err();
        assert!(matches!(err, CryptoError::MalformedStream(ref m) if m.contains("entry count")));

        // Forged binary workspace manifest claiming 0 entries and MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES + 1 fails immediately.
        let mut forged_attrs = forged[..forged.len() - 4].to_vec();
        forged_attrs.extend_from_slice(&0u32.to_be_bytes());
        forged_attrs.extend_from_slice(
            &u32::try_from(MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES + 1)
                .unwrap()
                .to_be_bytes(),
        );
        let err = decode_workspace_manifest_binary(&forged_attrs).unwrap_err();
        assert!(
            matches!(err, CryptoError::MalformedStream(ref m) if m.contains("custom attribute count"))
        );

        // `record_entry` enforces MAX_WORKSPACE_MANIFEST_ENTRIES.
        let mut manifest = WorkspaceManifest::new(ws_id, "Bounded", 1, now, now).unwrap();
        let blob = OpaqueBlobName::random();
        for i in 0..MAX_WORKSPACE_MANIFEST_ENTRIES {
            manifest.entries.insert(format!("/d/{i}"), blob.clone());
        }
        assert!(matches!(
            manifest.record_entry("/d/overflow", blob),
            Err(CryptoError::InvalidMetadata(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_manifest_folders_v3_binary_json_zeroize_and_debug_redaction() {
        use crate::envelope::{WrappedWorkspaceKeyLink, generate_symmetric_key};

        let policy = MemoryLockPolicy::BestEffort;
        let ws_id = WorkspaceId::random();
        let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let key = PayloadKey::generate().unwrap();
        let aad = b"manifest-v3-aad";

        // 1. Empty folders keeps V1 (no key_chain) and omits `"folders"` in JSON.
        let base_v1 = WorkspaceManifest::new(ws_id.clone(), "Boardroom", 1, now, now).unwrap();
        let v1_padded = serialize_and_pad_workspace_manifest(&base_v1, policy).unwrap();
        assert_eq!(v1_padded.as_slice()[4], INNER_WORKSPACE_MANIFEST_VERSION_V1);
        let v1_json = serde_json::to_string(&base_v1).unwrap();
        assert!(!v1_json.contains("\"folders\""));

        // Legacy JSON without `"folders"` deserializes cleanly with empty BTreeSet.
        let from_legacy_json: WorkspaceManifest = serde_json::from_str(&v1_json).unwrap();
        assert_eq!(from_legacy_json, base_v1);
        assert!(from_legacy_json.folders.is_empty());

        // 2. Empty folders with key_chain keeps V2 byte-identically.
        let wk1 = generate_symmetric_key(policy).unwrap();
        let wk2 = generate_symmetric_key(policy).unwrap();
        let link =
            WrappedWorkspaceKeyLink::wrap(&wk1, &wk2, ws_id.as_str(), 1, 2, CipherSuite::Aes256Gcm)
                .unwrap();
        let mut base_v2 = WorkspaceManifest::new(ws_id.clone(), "Boardroom", 2, now, now).unwrap();
        base_v2.record_wkek_link(link.clone()).unwrap();
        let v2_padded = serialize_and_pad_workspace_manifest(&base_v2, policy).unwrap();
        assert_eq!(v2_padded.as_slice()[4], INNER_WORKSPACE_MANIFEST_VERSION_V2);
        let decoded_v2 = unpad_and_deserialize_workspace_manifest(v2_padded.as_slice()).unwrap();
        assert_eq!(decoded_v2, base_v2);

        // 3. Non-empty folders emits V3 both with empty key_chain and populated key_chain.
        for with_key_chain in [false, true] {
            let mut manifest =
                WorkspaceManifest::new(ws_id.clone(), "Secret M&A Deal", 3, now, now).unwrap();
            manifest
                .record_entry("/Finance/2026/Budget.xlsx", OpaqueBlobName::random())
                .unwrap();
            manifest.add_folder("/Finance/2026/Q4").unwrap();
            manifest.add_folder("/Confidential_Empty_Folder").unwrap();
            if with_key_chain {
                manifest.record_wkek_link(link.clone()).unwrap();
            }

            let v3_padded = serialize_and_pad_workspace_manifest(&manifest, policy).unwrap();
            assert_eq!(v3_padded.as_slice()[4], INNER_WORKSPACE_MANIFEST_VERSION_V3);

            for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
                let sealed =
                    EncryptedWorkspaceManifest::seal(&ws_id, &manifest, suite, &key, aad).unwrap();
                let wire = sealed.to_bytes().unwrap();
                assert!(!contains_subsequence(&wire, b"Confidential_Empty_Folder"));
                assert!(!contains_subsequence(&wire, b"Finance"));
                let parsed = EncryptedWorkspaceManifest::from_bytes(&wire).unwrap();
                let opened = parsed.open(&ws_id, &key, aad).unwrap();
                assert_eq!(opened, manifest);
            }

            // JSON round-trip includes `"folders"` when non-empty.
            let json = serde_json::to_string(&manifest).unwrap();
            assert!(json.contains("\"folders\""));
            let json_back: WorkspaceManifest = serde_json::from_str(&json).unwrap();
            assert_eq!(json_back, manifest);

            // Redacted Debug shows count only and NEVER leaks plaintext folder names.
            let dbg = format!("{manifest:?}");
            assert!(dbg.contains("folders_count: 4"));
            assert!(!dbg.contains("Confidential_Empty_Folder"));
            assert!(!dbg.contains("Finance"));
            assert!(!dbg.contains("Secret M&A Deal"));

            // Zeroize & is_purged() cover folders.
            let mut scrubbed = manifest;
            assert!(!scrubbed.is_purged());
            scrubbed.purge();
            assert!(scrubbed.is_purged());
            assert!(scrubbed.folders.is_empty());
        }

        // `is_purged()` returns false if only `folders` is non-empty.
        let mut only_folders = WorkspaceManifest::new(ws_id, "Tmp", 1, now, now).unwrap();
        only_folders.purge();
        assert!(only_folders.is_purged());
        only_folders.folders.insert("/Residual".to_owned());
        assert!(!only_folders.is_purged());
        only_folders.zeroize();
        assert!(only_folders.is_purged());
    }

    #[test]
    fn workspace_manifest_binary_v3_decoder_rejects_malformed_inputs() {
        let ws_id = WorkspaceId::random();
        let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();

        let build_v3_prefix = |version: u8, entries: &[(&str, &OpaqueBlobName)]| -> Vec<u8> {
            let mut buf = Vec::new();
            buf.push(version);
            let ws_bytes = ws_id.as_str().as_bytes();
            buf.extend_from_slice(&u32::try_from(ws_bytes.len()).unwrap().to_be_bytes());
            buf.extend_from_slice(ws_bytes);
            let name = b"Manifest";
            buf.extend_from_slice(&u32::try_from(name.len()).unwrap().to_be_bytes());
            buf.extend_from_slice(name);
            buf.extend_from_slice(&1u64.to_be_bytes());
            buf.extend_from_slice(&now.timestamp().to_be_bytes());
            buf.extend_from_slice(&now.timestamp_subsec_nanos().to_be_bytes());
            buf.extend_from_slice(&now.timestamp().to_be_bytes());
            buf.extend_from_slice(&now.timestamp_subsec_nanos().to_be_bytes());
            buf.extend_from_slice(&u32::try_from(entries.len()).unwrap().to_be_bytes());
            for (path, blob) in entries {
                buf.extend_from_slice(&u32::try_from(path.len()).unwrap().to_be_bytes());
                buf.extend_from_slice(path.as_bytes());
                let b = blob.as_str().as_bytes();
                buf.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
                buf.extend_from_slice(b);
            }
            buf.extend_from_slice(&0u32.to_be_bytes()); // attr_count = 0
            buf.extend_from_slice(&0u32.to_be_bytes()); // key_chain link_count = 0
            buf
        };

        // 1. Unknown versions (0 and 4) rejected.
        for bad_ver in [0u8, 4u8] {
            let mut raw = build_v3_prefix(bad_ver, &[]);
            raw.extend_from_slice(&0u32.to_be_bytes());
            assert!(matches!(
                decode_workspace_manifest_binary(&raw),
                Err(CryptoError::UnsupportedFormat(_))
            ));
        }

        // 2. folder_count > MAX_WORKSPACE_MANIFEST_FOLDERS rejected immediately.
        let mut over_count = build_v3_prefix(INNER_WORKSPACE_MANIFEST_VERSION_V3, &[]);
        over_count.extend_from_slice(
            &u32::try_from(MAX_WORKSPACE_MANIFEST_FOLDERS + 1)
                .unwrap()
                .to_be_bytes(),
        );
        assert!(matches!(
            decode_workspace_manifest_binary(&over_count),
            Err(CryptoError::MalformedStream(ref m)) if m.contains("folder count")
        ));

        // 3. Duplicate folder path rejected.
        let mut dup = build_v3_prefix(INNER_WORKSPACE_MANIFEST_VERSION_V3, &[]);
        dup.extend_from_slice(&2u32.to_be_bytes());
        for f in ["/Reports", "/Reports"] {
            dup.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
            dup.extend_from_slice(f.as_bytes());
        }
        assert!(matches!(
            decode_workspace_manifest_binary(&dup),
            Err(CryptoError::MalformedStream(ref m)) if m.contains("duplicate folder")
        ));

        // 4. Invalid folder paths rejected with zero plaintext path leakage.
        for bad_folder in [
            "/",
            "/SecretA/../B",
            "/SecretB/CON",
            "/SecretC/",
            "/SecretD\\B",
            "/SecretE\u{202E}Dir",
        ] {
            let mut invalid = build_v3_prefix(INNER_WORKSPACE_MANIFEST_VERSION_V3, &[]);
            invalid.extend_from_slice(&1u32.to_be_bytes());
            invalid.extend_from_slice(&u32::try_from(bad_folder.len()).unwrap().to_be_bytes());
            invalid.extend_from_slice(bad_folder.as_bytes());
            let err = decode_workspace_manifest_binary(&invalid).unwrap_err();
            assert!(matches!(err, CryptoError::InvalidMetadata(_)));
            assert!(!err.to_string().contains("Secret"));
        }

        // 5. Trailing bytes rejected.
        let mut trailing = build_v3_prefix(INNER_WORKSPACE_MANIFEST_VERSION_V3, &[]);
        trailing.extend_from_slice(&1u32.to_be_bytes());
        let ok_folder = b"/Valid";
        trailing.extend_from_slice(&u32::try_from(ok_folder.len()).unwrap().to_be_bytes());
        trailing.extend_from_slice(ok_folder);
        trailing.push(0xFF);
        assert!(matches!(
            decode_workspace_manifest_binary(&trailing),
            Err(CryptoError::MalformedStream(ref m)) if m.contains("trailing")
        ));

        // 6. Colliding file & folder in V3 stream rejected by manifest.validate().
        let blob = OpaqueBlobName::random();
        let mut collide =
            build_v3_prefix(INNER_WORKSPACE_MANIFEST_VERSION_V3, &[("/Clash", &blob)]);
        collide.extend_from_slice(&1u32.to_be_bytes());
        let f = b"/Clash/Sub";
        collide.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        collide.extend_from_slice(f);
        assert!(matches!(
            decode_workspace_manifest_binary(&collide),
            Err(CryptoError::InvalidMetadata(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn folder_validation_enforces_segments_bidi_control_windows_reserved_depth_length_and_collisions()
     {
        // Valid segments including internal spaces and multi-byte UTF-8 within 200 bytes.
        assert!(validate_folder_segment("Reports").is_ok());
        assert!(validate_folder_segment("Project Reports 2026").is_ok());
        assert!(validate_folder_segment("CONSOLE").is_ok());
        assert!(validate_folder_segment("COM10").is_ok());
        assert!(validate_folder_segment("LPT0").is_ok());
        assert!(validate_folder_segment(&"a".repeat(MAX_FOLDER_SEGMENT_BYTES)).is_ok());
        // 66 * 3 = 198 UTF-8 bytes accepted; 67 * 3 = 201 UTF-8 bytes rejected.
        assert!(validate_folder_segment(&"€".repeat(66)).is_ok());
        assert!(validate_folder_segment(&"€".repeat(67)).is_err());
        assert!(validate_folder_segment(&"a".repeat(MAX_FOLDER_SEGMENT_BYTES + 1)).is_err());

        // Traversal, separators, empty/whitespace-only, control chars.
        for bad_seg in [
            "",
            "   ",
            ".",
            "..",
            "a/b",
            "a\\b",
            "bad\0name",
            "line\nbreak",
            "tab\there",
            "ctrl\x1fchar",
            "del\x7fchar",
            "nel\u{0085}char",
        ] {
            let err = validate_folder_segment(bad_seg).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidMetadata(_)),
                "expected InvalidMetadata for `{bad_seg:?}`"
            );
        }

        // All required Unicode Bidi/format characters.
        let bidi_chars = [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{FEFF}',
        ];
        for ch in bidi_chars {
            let seg = format!("secret{ch}folder");
            let err = validate_folder_segment(&seg).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidMetadata(_)),
                "expected Bidi char U+{:04X} to be rejected",
                u32::from(ch)
            );
            assert!(!err.to_string().contains("secret"));
        }

        // Windows reserved device names (bare, mixed case, extensions, trailing spaces).
        let mut windows_reserved = vec![
            "CON".to_owned(),
            "PRN".to_owned(),
            "AUX".to_owned(),
            "NUL".to_owned(),
            "con".to_owned(),
            "NuL".to_owned(),
            "CON.txt".to_owned(),
            "NUL.tar.gz".to_owned(),
            "CON .txt".to_owned(),
            "CON   ".to_owned(),
            "NUL.".to_owned(),
            "  prn.docx ".to_owned(),
        ];
        for n in 1..=9 {
            windows_reserved.push(format!("COM{n}"));
            windows_reserved.push(format!("com{n}.pdf"));
            windows_reserved.push(format!("LPT{n}"));
            windows_reserved.push(format!("lpt{n} .txt"));
        }
        for reserved in &windows_reserved {
            let err = validate_folder_segment(reserved).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidMetadata(_)),
                "expected Windows reserved name `{reserved}` to be rejected"
            );
            assert!(!err.to_string().contains(reserved.trim()));
        }

        // Folder path structural checks.
        for bad_path in [
            "",
            "/",
            "Relative/Path",
            "/Trailing/",
            "/Double//Slash",
            "/Back\\Slash",
            "/Dot/.",
            "/DotDot/..",
            "/Zero\0Byte",
            "/Secret/CON.txt",
        ] {
            let err = validate_folder_path(bad_path).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidMetadata(_)),
                "expected `{bad_path:?}` to fail validate_folder_path"
            );
            assert!(!err.to_string().contains("Secret"));
        }

        // Exact depth boundary: 64 accepted, 65 rejected.
        let depth_64 = format!(
            "/{}",
            (0..MAX_FOLDER_PATH_SEGMENTS)
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        assert!(validate_folder_path(&depth_64).is_ok());
        let depth_65 = format!("{depth_64}/extra");
        assert!(matches!(
            validate_folder_path(&depth_65),
            Err(CryptoError::InvalidMetadata(_))
        ));

        // Exact total path byte boundary: 4096 accepted, 4097 rejected.
        // 20 segments of 200 bytes + 20 slashes = 4020 bytes; + "/"+75 bytes = 4096 bytes.
        let mut exact_4096 = String::new();
        for _ in 0..20 {
            exact_4096.push('/');
            exact_4096.push_str(&"a".repeat(200));
        }
        exact_4096.push('/');
        exact_4096.push_str(&"b".repeat(75));
        assert_eq!(exact_4096.len(), MAX_VIRTUAL_PATH_BYTES);
        assert!(validate_folder_path(&exact_4096).is_ok());
        let over_4096 = format!("{exact_4096}c");
        assert_eq!(over_4096.len(), MAX_VIRTUAL_PATH_BYTES + 1);
        assert!(matches!(
            validate_folder_path(&over_4096),
            Err(CryptoError::InvalidMetadata(_))
        ));

        // WorkspaceManifest::validate() collision & folder-count enforcement.
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let blob = OpaqueBlobName::random();

        // Folder as ancestor of file is VALID.
        let mut valid = WorkspaceManifest::new(ws_id.clone(), "Team", 1, now, now).unwrap();
        valid.folders.insert("/Reports".to_owned());
        valid
            .entries
            .insert("/Reports/Q4.pdf".to_owned(), blob.clone());
        assert!(valid.validate().is_ok());

        // Exact file == folder collision is INVALID (zero path leak).
        let mut exact_clash = WorkspaceManifest::new(ws_id.clone(), "Team", 1, now, now).unwrap();
        exact_clash
            .entries
            .insert("/SecretDoc".to_owned(), blob.clone());
        exact_clash.folders.insert("/SecretDoc".to_owned());
        let err = exact_clash.validate().unwrap_err();
        assert!(matches!(err, CryptoError::InvalidMetadata(_)));
        assert!(!err.to_string().contains("SecretDoc"));

        // File as ancestor of folder is INVALID.
        let mut file_ancestor_folder =
            WorkspaceManifest::new(ws_id.clone(), "Team", 1, now, now).unwrap();
        file_ancestor_folder
            .entries
            .insert("/SecretFile".to_owned(), blob.clone());
        file_ancestor_folder
            .folders
            .insert("/SecretFile/Sub".to_owned());
        let err = file_ancestor_folder.validate().unwrap_err();
        assert!(matches!(err, CryptoError::InvalidMetadata(_)));
        assert!(!err.to_string().contains("SecretFile"));

        // File as ancestor of another file is INVALID.
        let mut file_ancestor_file =
            WorkspaceManifest::new(ws_id.clone(), "Team", 1, now, now).unwrap();
        file_ancestor_file
            .entries
            .insert("/SecretFile".to_owned(), blob.clone());
        file_ancestor_file
            .entries
            .insert("/SecretFile/Child.txt".to_owned(), blob);
        let err = file_ancestor_file.validate().unwrap_err();
        assert!(matches!(err, CryptoError::InvalidMetadata(_)));
        assert!(!err.to_string().contains("SecretFile"));

        // Folder count > MAX_WORKSPACE_MANIFEST_FOLDERS is INVALID.
        let mut over_folders = WorkspaceManifest::new(ws_id, "Team", 1, now, now).unwrap();
        for i in 0..=MAX_WORKSPACE_MANIFEST_FOLDERS {
            over_folders.folders.insert(format!("/f{i}"));
        }
        assert!(matches!(
            over_folders.validate(),
            Err(CryptoError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn workspace_manifest_add_folder_semantics_and_errors() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let mut manifest = WorkspaceManifest::new(ws_id, "Team", 1, now, now).unwrap();

        // Single folder.
        let res = manifest.add_folder("/Reports").unwrap();
        assert_eq!(res.folder_path, "/Reports");
        assert_eq!(res.created_folders, vec!["/Reports"]);
        assert!(manifest.folders.contains("/Reports"));

        // Nested folder creates all missing ancestors in deterministic top-down order.
        let nested = manifest.add_folder("/Finance/2026/Q4").unwrap();
        assert_eq!(nested.folder_path, "/Finance/2026/Q4");
        assert_eq!(
            nested.created_folders,
            vec!["/Finance", "/Finance/2026", "/Finance/2026/Q4"]
        );

        // Sibling under existing ancestor only creates the leaf.
        let sibling = manifest.add_folder("/Finance/2026/Q3").unwrap();
        assert_eq!(sibling.created_folders, vec!["/Finance/2026/Q3"]);

        // Implicit ancestor from legacy entry.
        manifest
            .record_entry("/Legacy/Note.md", OpaqueBlobName::random())
            .unwrap();
        assert_eq!(
            manifest.add_folder("/Legacy"),
            Err(ManifestMutationError::AlreadyExists)
        );
        assert_eq!(
            manifest.add_folder("/legacy"),
            Err(ManifestMutationError::AlreadyExists)
        );
        let under_implicit = manifest.add_folder("/Legacy/Sub").unwrap();
        assert_eq!(under_implicit.folder_path, "/Legacy/Sub");
        assert_eq!(
            under_implicit.created_folders,
            vec!["/Legacy", "/Legacy/Sub"]
        );
        assert!(manifest.folders.contains("/Legacy"));
        assert!(manifest.folders.contains("/Legacy/Sub"));

        // Duplicate explicit folder (exact & ASCII case-insensitive).
        assert_eq!(
            manifest.add_folder("/Reports"),
            Err(ManifestMutationError::AlreadyExists)
        );
        assert_eq!(
            manifest.add_folder("/reports"),
            Err(ManifestMutationError::AlreadyExists)
        );
        // Case-mismatched ancestor collision.
        assert_eq!(
            manifest.add_folder("/reports/2026"),
            Err(ManifestMutationError::Conflict)
        );

        // File collisions (exact, case-insensitive, and intermediate ancestor).
        manifest
            .record_entry("/Plan.docx", OpaqueBlobName::random())
            .unwrap();
        assert_eq!(
            manifest.add_folder("/Plan.docx"),
            Err(ManifestMutationError::Conflict)
        );
        assert_eq!(
            manifest.add_folder("/plan.docx"),
            Err(ManifestMutationError::Conflict)
        );
        assert_eq!(
            manifest.add_folder("/Plan.docx/Nested"),
            Err(ManifestMutationError::Conflict)
        );

        // Depth 64 accepted, depth 65 rejected with DepthExceeded.
        let depth_64 = format!(
            "/{}",
            (0..MAX_FOLDER_PATH_SEGMENTS)
                .map(|i| format!("p{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let depth_65 = format!("{depth_64}/too_deep");
        assert_eq!(
            manifest.add_folder(&depth_65),
            Err(ManifestMutationError::DepthExceeded)
        );
        assert!(manifest.add_folder(&depth_64).is_ok());

        // Invalid paths.
        assert_eq!(
            manifest.add_folder("/"),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(
            manifest.add_folder("/CON"),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(
            manifest.add_folder("/Bad/"),
            Err(ManifestMutationError::InvalidPath)
        );

        // FolderCountExceeded leaves manifest atomically unchanged even on nested add.
        let mut full = WorkspaceManifest::new(WorkspaceId::random(), "Full", 1, now, now).unwrap();
        for i in 0..(MAX_WORKSPACE_MANIFEST_FOLDERS - 1) {
            full.folders.insert(format!("/f{i}"));
        }
        let snapshot = full.clone();
        assert_eq!(
            full.add_folder("/One/Two"),
            Err(ManifestMutationError::FolderCountExceeded)
        );
        assert_eq!(full, snapshot);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_manifest_rename_item_semantics_atomicity_and_edge_cases() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let mut manifest = WorkspaceManifest::new(ws_id, "Team", 1, now, now).unwrap();
        let blob_a = OpaqueBlobName::random();
        let blob_b = OpaqueBlobName::random();
        let blob_sib = OpaqueBlobName::random();
        let blob_imp = OpaqueBlobName::random();

        manifest.add_folder("/Alpha/Sub/Empty").unwrap();
        manifest.add_folder("/Alpha2").unwrap();
        manifest
            .record_entry("/Alpha/Sub/Doc.md", blob_a.clone())
            .unwrap();
        manifest
            .record_entry("/Alpha2/Sibling.md", blob_sib.clone())
            .unwrap();
        manifest
            .record_entry("/ImplicitOnly/Deep/File.txt", blob_imp.clone())
            .unwrap();
        manifest
            .record_entry("/report.docx", blob_b.clone())
            .unwrap();

        // 1. Rename file (case-only self-rename succeeds!).
        let file_res = manifest
            .rename_item(ManifestItemKind::File, "/report.docx", "Report.docx")
            .unwrap();
        assert_eq!(file_res.old_path, "/report.docx");
        assert_eq!(file_res.new_path, "/Report.docx");
        assert_eq!(
            file_res.renamed_files,
            vec![("/report.docx".to_owned(), "/Report.docx".to_owned())]
        );
        assert_eq!(file_res.renamed_folders, Vec::<(String, String)>::new());
        assert_eq!(manifest.entries.get("/Report.docx"), Some(&blob_b));
        assert!(!manifest.entries.contains_key("/report.docx"));

        // 2. Rename explicit folder subtree; sibling `/Alpha2` must remain untouched!
        let folder_res = manifest
            .rename_item(ManifestItemKind::Folder, "/Alpha", "Beta")
            .unwrap();
        assert_eq!(folder_res.old_path, "/Alpha");
        assert_eq!(folder_res.new_path, "/Beta");
        assert_eq!(
            folder_res.renamed_files,
            vec![(
                "/Alpha/Sub/Doc.md".to_owned(),
                "/Beta/Sub/Doc.md".to_owned()
            )]
        );
        assert_eq!(
            folder_res.renamed_folders,
            vec![
                ("/Alpha".to_owned(), "/Beta".to_owned()),
                ("/Alpha/Sub".to_owned(), "/Beta/Sub".to_owned()),
                ("/Alpha/Sub/Empty".to_owned(), "/Beta/Sub/Empty".to_owned()),
            ]
        );
        assert!(manifest.folders.contains("/Beta"));
        assert!(manifest.folders.contains("/Beta/Sub/Empty"));
        assert!(!manifest.folders.contains("/Alpha"));
        assert!(manifest.folders.contains("/Alpha2"));
        assert_eq!(manifest.entries.get("/Alpha2/Sibling.md"), Some(&blob_sib));
        assert_eq!(manifest.entries.get("/Beta/Sub/Doc.md"), Some(&blob_a));

        // 3. Case-only folder self-rename (`/Beta` -> `/beta`) succeeds!
        let case_folder = manifest
            .rename_item(ManifestItemKind::Folder, "/Beta", "beta")
            .unwrap();
        assert_eq!(case_folder.new_path, "/beta");
        assert!(manifest.folders.contains("/beta/Sub/Empty"));
        assert_eq!(manifest.entries.get("/beta/Sub/Doc.md"), Some(&blob_a));

        // 4. Rename implicit folder materializes it and rewrites descendants.
        let imp_res = manifest
            .rename_item(ManifestItemKind::Folder, "/ImplicitOnly", "ExplicitNow")
            .unwrap();
        assert_eq!(
            imp_res.renamed_files,
            vec![(
                "/ImplicitOnly/Deep/File.txt".to_owned(),
                "/ExplicitNow/Deep/File.txt".to_owned()
            )]
        );
        assert_eq!(
            imp_res.renamed_folders,
            vec![
                ("/ImplicitOnly".to_owned(), "/ExplicitNow".to_owned()),
                (
                    "/ImplicitOnly/Deep".to_owned(),
                    "/ExplicitNow/Deep".to_owned()
                ),
            ]
        );
        assert!(manifest.folders.contains("/ExplicitNow"));
        assert_eq!(
            manifest.entries.get("/ExplicitNow/Deep/File.txt"),
            Some(&blob_imp)
        );

        // 5. Error cases & zero partial mutation.
        let before_errors = manifest.clone();
        assert_eq!(
            manifest.rename_item(ManifestItemKind::Folder, "/beta", "beta"),
            Err(ManifestMutationError::AlreadyExists)
        );
        assert_eq!(
            manifest.rename_item(ManifestItemKind::Folder, "/beta", "alpha2"),
            Err(ManifestMutationError::Conflict)
        );
        assert_eq!(
            manifest.rename_item(ManifestItemKind::File, "/Report.docx", "ALPHA2"),
            Err(ManifestMutationError::Conflict)
        );
        assert_eq!(
            manifest.rename_item(ManifestItemKind::Folder, "/Missing", "New"),
            Err(ManifestMutationError::NotFound)
        );
        assert_eq!(
            manifest.rename_item(ManifestItemKind::File, "/Missing.txt", "New.txt"),
            Err(ManifestMutationError::NotFound)
        );
        assert_eq!(
            manifest.rename_item(ManifestItemKind::Folder, "/", "Root"),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(
            manifest.rename_item(ManifestItemKind::Folder, "/beta", "bad/name"),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(
            manifest.rename_item(ManifestItemKind::File, "/Report.docx", "CON.docx"),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(manifest, before_errors);

        // 6. Total path length overflow (> 4096 bytes) during folder rename fails atomically.
        let mut long_manifest =
            WorkspaceManifest::new(WorkspaceId::random(), "Long", 1, now, now).unwrap();
        let mut deep_path = "/a".to_owned();
        for _ in 0..20 {
            deep_path.push('/');
            deep_path.push_str(&"x".repeat(199));
        }
        assert!(deep_path.len() <= MAX_VIRTUAL_PATH_BYTES);
        long_manifest.add_folder(&deep_path).unwrap();
        let long_before = long_manifest.clone();
        assert_eq!(
            long_manifest.rename_item(ManifestItemKind::Folder, "/a", &"y".repeat(200)),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(long_manifest, long_before);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_manifest_move_item_semantics_atomicity_and_edge_cases() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let mut manifest = WorkspaceManifest::new(ws_id, "Team", 1, now, now).unwrap();
        let blob_1 = OpaqueBlobName::random();
        let blob_2 = OpaqueBlobName::random();

        manifest.add_folder("/Archive").unwrap();
        manifest.add_folder("/Alpha/Sub").unwrap();
        manifest.add_folder("/Alpha2").unwrap();
        manifest
            .record_entry("/Projects/Solo.md", blob_1.clone())
            .unwrap();
        manifest
            .record_entry("/Alpha/Sub/Deep/Report.pdf", blob_2.clone())
            .unwrap();

        // 1. Move sole file out of implicit `/Projects` to `/Archive` -> `/Projects` preserved!
        let file_move = manifest
            .move_item(ManifestItemKind::File, "/Projects/Solo.md", "/Archive")
            .unwrap();
        assert_eq!(file_move.source_path, "/Projects/Solo.md");
        assert_eq!(file_move.destination_path, "/Archive/Solo.md");
        assert_eq!(
            file_move.moved_files,
            vec![(
                "/Projects/Solo.md".to_owned(),
                "/Archive/Solo.md".to_owned()
            )]
        );
        assert!(manifest.folders.contains("/Projects"));
        assert_eq!(manifest.entries.get("/Archive/Solo.md"), Some(&blob_1));

        // 2. Move file back to root `"/"`.
        let to_root = manifest
            .move_item(ManifestItemKind::File, "/Archive/Solo.md", "/")
            .unwrap();
        assert_eq!(to_root.destination_path, "/Solo.md");
        assert!(manifest.entries.contains_key("/Solo.md"));
        assert!(manifest.folders.contains("/Archive"));

        // 3. Move folder subtree `/Alpha` into sibling `/Alpha2` (must NOT falsely trigger cycle!).
        let into_sibling = manifest
            .move_item(ManifestItemKind::Folder, "/Alpha", "/Alpha2")
            .unwrap();
        assert_eq!(into_sibling.destination_path, "/Alpha2/Alpha");
        assert_eq!(
            into_sibling.moved_files,
            vec![(
                "/Alpha/Sub/Deep/Report.pdf".to_owned(),
                "/Alpha2/Alpha/Sub/Deep/Report.pdf".to_owned()
            )]
        );
        assert_eq!(
            into_sibling.moved_folders,
            vec![
                ("/Alpha".to_owned(), "/Alpha2/Alpha".to_owned()),
                ("/Alpha/Sub".to_owned(), "/Alpha2/Alpha/Sub".to_owned()),
                (
                    "/Alpha/Sub/Deep".to_owned(),
                    "/Alpha2/Alpha/Sub/Deep".to_owned()
                ),
            ]
        );
        assert_eq!(
            manifest.entries.get("/Alpha2/Alpha/Sub/Deep/Report.pdf"),
            Some(&blob_2)
        );

        // 4. Move nested folder `/Alpha2/Alpha` back to root `"/"` -> `/Alpha2` preserved.
        let folder_to_root = manifest
            .move_item(ManifestItemKind::Folder, "/Alpha2/Alpha", "/")
            .unwrap();
        assert_eq!(folder_to_root.destination_path, "/Alpha");
        assert!(manifest.folders.contains("/Alpha2"));
        assert!(manifest.folders.contains("/Alpha/Sub"));

        // 5. Rejections: cycles, current parent no-op, file dest, missing dest/source, collision.
        let snapshot = manifest.clone();
        // Cycle: self and descendant.
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Alpha", "/Alpha"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Alpha", "/Alpha/Sub"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Alpha", "/Alpha/Sub/Deep"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        // No-op move into current parent.
        assert_eq!(
            manifest.move_item(ManifestItemKind::File, "/Solo.md", "/"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Alpha/Sub", "/Alpha"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        // Move into a file target.
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Alpha", "/Solo.md"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        // Nonexistent destination or source.
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Alpha", "/DoesNotExist"),
            Err(ManifestMutationError::NotFound)
        );
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Missing", "/Archive"),
            Err(ManifestMutationError::NotFound)
        );
        // Root source rejected.
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/", "/Archive"),
            Err(ManifestMutationError::InvalidPath)
        );
        // Case-insensitive collision at destination.
        manifest.add_folder("/Archive/alpha").unwrap();
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Alpha", "/Archive"),
            Err(ManifestMutationError::Conflict)
        );
        manifest.folders.remove("/Archive/alpha");
        assert_eq!(manifest, snapshot);

        // 6. Depth overflow on subtree move fails atomically with DepthExceeded.
        let mut deep_manifest =
            WorkspaceManifest::new(WorkspaceId::random(), "Deep", 1, now, now).unwrap();
        let depth_63 = format!(
            "/{}",
            (0..63)
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        deep_manifest.add_folder(&depth_63).unwrap();
        deep_manifest.add_folder("/MoveMe/Child").unwrap();
        let deep_before = deep_manifest.clone();
        assert_eq!(
            deep_manifest.move_item(ManifestItemKind::Folder, "/MoveMe", &depth_63),
            Err(ManifestMutationError::DepthExceeded)
        );
        assert_eq!(deep_manifest, deep_before);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_manifest_delete_item_semantics_blob_refcounting_and_zero_leakage() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let mut manifest = WorkspaceManifest::new(ws_id, "Team", 1, now, now).unwrap();

        let blob_unique = OpaqueBlobName::random();
        let blob_shared = OpaqueBlobName::random();
        let blob_dup_inside = OpaqueBlobName::random();
        let blob_keep = OpaqueBlobName::random();

        // Root rejection.
        assert_eq!(
            manifest.delete_item(ManifestItemKind::Folder, "/", false),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(
            manifest.delete_item(ManifestItemKind::File, "/", false),
            Err(ManifestMutationError::InvalidPath)
        );

        // File delete: preserves non-root parent & respects shared blob references.
        manifest
            .record_entry("/Docs/Unique.md", blob_unique.clone())
            .unwrap();
        manifest
            .record_entry("/Docs/SharedA.md", blob_shared.clone())
            .unwrap();
        manifest
            .record_entry("/Keep/SharedB.md", blob_shared.clone())
            .unwrap();

        let del_shared = manifest
            .delete_item(ManifestItemKind::File, "/Docs/SharedA.md", false)
            .unwrap();
        assert_eq!(del_shared.unreferenced_blobs, Vec::<OpaqueBlobName>::new());
        // `/Docs/Unique.md` still remains, so `/Docs` stays implicit without upgrading to V3.
        assert!(!manifest.folders.contains("/Docs"));

        let del_unique = manifest
            .delete_item(ManifestItemKind::File, "/Docs/Unique.md", false)
            .unwrap();
        assert_eq!(del_unique.unreferenced_blobs, vec![blob_unique]);
        // Deleting the last child preserves `/Docs` explicitly in `manifest.folders`.
        assert!(manifest.folders.contains("/Docs"));

        // Empty folder delete succeeds with recursive = false and preserves non-root parent.
        manifest.add_folder("/Docs/EmptyChild").unwrap();
        let del_empty = manifest
            .delete_item(ManifestItemKind::Folder, "/Docs/EmptyChild", false)
            .unwrap();
        assert_eq!(del_empty.deleted_folders, vec!["/Docs/EmptyChild"]);
        assert_eq!(
            del_empty.deleted_files,
            Vec::<(String, OpaqueBlobName)>::new()
        );
        assert!(manifest.folders.contains("/Docs"));
        assert!(!manifest.folders.contains("/Docs/EmptyChild"));

        // Non-empty folder with mixed explicit & implicit descendants.
        manifest.add_folder("/Alpha/ExplicitEmpty").unwrap();
        manifest.add_folder("/Alpha2").unwrap();
        manifest
            .record_entry("/Alpha/ImplicitSub/One.md", blob_dup_inside.clone())
            .unwrap();
        manifest
            .record_entry("/Alpha/ImplicitSub/Two.md", blob_dup_inside.clone())
            .unwrap();
        manifest
            .record_entry("/Alpha/SharedRef.md", blob_shared.clone())
            .unwrap();
        manifest
            .record_entry("/Alpha2/Safe.md", blob_keep.clone())
            .unwrap();

        // Non-recursive delete fails closed with exact counts and ZERO mutation.
        let before_non_recursive = manifest.clone();
        assert_eq!(
            manifest.delete_item(ManifestItemKind::Folder, "/Alpha", false),
            Err(ManifestMutationError::FolderNotEmpty {
                child_file_count: 3,
                child_folder_count: 2, // /Alpha/ExplicitEmpty + /Alpha/ImplicitSub
                restricted_file_count: 0,
            })
        );
        assert_eq!(manifest, before_non_recursive);

        // Recursive delete removes subtree, deduplicates unreferenced blobs, keeps shared & sibling!
        let del_rec = manifest
            .delete_item(ManifestItemKind::Folder, "/Alpha", true)
            .unwrap();
        assert_eq!(del_rec.deleted_path, "/Alpha");
        assert_eq!(del_rec.deleted_files.len(), 3);
        assert_eq!(
            del_rec.deleted_folders,
            vec!["/Alpha", "/Alpha/ExplicitEmpty", "/Alpha/ImplicitSub"]
        );
        // `blob_dup_inside` appears twice in deleted_files -> deduplicated once;
        // `blob_shared` is still referenced by `/Keep/SharedB.md` -> NOT in unreferenced_blobs!
        assert_eq!(del_rec.unreferenced_blobs, vec![blob_dup_inside]);
        assert!(manifest.folders.contains("/Alpha2"));
        assert_eq!(manifest.entries.get("/Alpha2/Safe.md"), Some(&blob_keep));
        assert_eq!(manifest.entries.get("/Keep/SharedB.md"), Some(&blob_shared));

        // Missing items return NotFound.
        assert_eq!(
            manifest.delete_item(ManifestItemKind::Folder, "/Alpha", true),
            Err(ManifestMutationError::NotFound)
        );
        assert_eq!(
            manifest.delete_item(ManifestItemKind::File, "/NoSuch.md", false),
            Err(ManifestMutationError::NotFound)
        );

        // Serde snake_case check for ManifestItemKind.
        assert_eq!(
            serde_json::to_string(&ManifestItemKind::Folder).unwrap(),
            "\"folder\""
        );
        assert_eq!(
            serde_json::to_string(&ManifestItemKind::File).unwrap(),
            "\"file\""
        );

        // Zero plaintext leakage in ManifestMutationError Display and Debug.
        let errors = [
            ManifestMutationError::InvalidPath,
            ManifestMutationError::NotFound,
            ManifestMutationError::AlreadyExists,
            ManifestMutationError::Conflict,
            ManifestMutationError::DepthExceeded,
            ManifestMutationError::FolderCountExceeded,
            ManifestMutationError::InvalidMoveTarget,
            ManifestMutationError::FolderNotEmpty {
                child_file_count: 3,
                child_folder_count: 2,
                restricted_file_count: 1,
            },
            ManifestMutationError::ValidationFailed,
        ];
        for err in errors {
            let disp = format!("{err}");
            let dbg = format!("{err:?}");
            assert_ne!(disp, "");
            assert!(!disp.contains('/'));
            assert!(!dbg.contains('/'));
        }
    }

    #[test]
    fn validate_folder_segment_rejects_space_padded_dot_segments_without_false_positives() {
        for bad in [
            ".",
            "..",
            " .",
            ". ",
            " . ",
            " ..",
            ".. ",
            " .. ",
            "\u{00A0}.",
            ".\u{2003}",
            "\u{3000}..",
            ".gitignore",
            "..hidden",
            "foo.",
            "foo .",
            "...",
            " .gitignore ",
            "Reports ",
            " Reports",
            "CON:ads",
            "NUL:foo",
            "aux:stream",
            "foo:bar",
            "%2e%2e",
            "%2f",
            "%5c",
            "%00",
            "%E2%80%AEreport",
            "%20Leading",
            "Trailing%20",
            "CON%2etxt",
            "Report%2e",
            "res_workspace_manifest",
            "__workspace_manifest__",
            "manifest.vblob",
        ] {
            let err = validate_folder_segment(bad).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidMetadata(_)),
                "expected invalid segment `{bad:?}` to be rejected"
            );
            let bad_path = format!("/Safe/{bad}");
            assert!(
                validate_folder_path(&bad_path).is_err(),
                "expected path `{bad_path:?}` to be rejected"
            );
        }

        for good in [
            "Reports",
            "2026-Q4",
            "Budget_Final.xlsx",
            "Quarterly Review 2026",
            "CON_Archive",
            "v1.2.3-notes.md",
            "财务报告",
        ] {
            assert!(
                validate_folder_segment(good).is_ok(),
                "expected legitimate segment `{good:?}` to be accepted"
            );
            assert!(
                validate_folder_path(&format!("/Safe/{good}")).is_ok(),
                "expected path with legitimate segment `{good:?}` to be accepted"
            );
        }

        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let mut manifest = WorkspaceManifest::new(ws_id, "Team", 1, now, now).unwrap();
        manifest.add_folder("/Safe").unwrap();
        for bad in [" .", ". ", " . ", " ..", ".. ", " .. ", "CON:ads", "foo."] {
            assert_eq!(
                manifest.add_folder(&format!("/{bad}")),
                Err(ManifestMutationError::InvalidPath)
            );
            assert_eq!(
                manifest.rename_item(ManifestItemKind::Folder, "/Safe", bad),
                Err(ManifestMutationError::InvalidPath)
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_manifest_legacy_implicit_folders_never_deadlock_crud() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let long_dir = format!("/{}", "d".repeat(220));
        let legacy_dirs = [
            "/CON".to_owned(),
            "/aux".to_owned(),
            long_dir,
            "/dir\tname".to_owned(),
            "/\u{FEFF}Imported".to_owned(),
        ];

        for legacy_dir in &legacy_dirs {
            let file_path = format!("{legacy_dir}/doc.md");
            let blob = OpaqueBlobName::random();

            // 1. Deleting sole file inside a legacy implicit folder succeeds cleanly.
            let mut del_file_manifest =
                WorkspaceManifest::new(ws_id.clone(), "Legacy", 1, now, now).unwrap();
            del_file_manifest
                .record_entry(&file_path, blob.clone())
                .unwrap();
            assert!(del_file_manifest.validate().is_ok());

            let del_res = del_file_manifest
                .delete_item(ManifestItemKind::File, &file_path, false)
                .unwrap();
            assert_eq!(del_res.deleted_path, file_path);
            assert_eq!(del_res.unreferenced_blobs, vec![blob.clone()]);
            assert!(del_file_manifest.entries.is_empty());
            assert!(del_file_manifest.folders.is_empty());
            assert!(del_file_manifest.validate().is_ok());

            // 2. Moving sole file out of a legacy implicit folder to root and to `/Safe` succeeds.
            for dest in ["/", "/Safe"] {
                let mut move_file_manifest =
                    WorkspaceManifest::new(ws_id.clone(), "Legacy", 1, now, now).unwrap();
                move_file_manifest
                    .record_entry(&file_path, blob.clone())
                    .unwrap();
                if dest != "/" {
                    move_file_manifest.add_folder(dest).unwrap();
                }
                let expected_dest = if dest == "/" {
                    "/doc.md".to_owned()
                } else {
                    format!("{dest}/doc.md")
                };
                let mv = move_file_manifest
                    .move_item(ManifestItemKind::File, &file_path, dest)
                    .unwrap();
                assert_eq!(mv.destination_path, expected_dest);
                assert_eq!(move_file_manifest.entries.get(&expected_dest), Some(&blob));
                assert!(!move_file_manifest.folders.contains(legacy_dir));
                assert!(move_file_manifest.validate().is_ok());
            }

            // 3. Renaming the legacy implicit folder to a safe name succeeds.
            let mut rename_manifest =
                WorkspaceManifest::new(ws_id.clone(), "Legacy", 1, now, now).unwrap();
            rename_manifest
                .record_entry(&file_path, blob.clone())
                .unwrap();
            let ren = rename_manifest
                .rename_item(ManifestItemKind::Folder, legacy_dir, "SafeFolder")
                .unwrap();
            assert_eq!(ren.old_path, *legacy_dir);
            assert_eq!(ren.new_path, "/SafeFolder");
            assert_eq!(
                ren.renamed_files,
                vec![(file_path.clone(), "/SafeFolder/doc.md".to_owned())]
            );
            assert!(rename_manifest.folders.contains("/SafeFolder"));
            assert_eq!(
                rename_manifest.entries.get("/SafeFolder/doc.md"),
                Some(&blob)
            );
            assert!(rename_manifest.validate().is_ok());

            // 4. Non-recursive delete reports FolderNotEmpty; recursive delete succeeds cleanly.
            let mut del_folder_manifest =
                WorkspaceManifest::new(ws_id.clone(), "Legacy", 1, now, now).unwrap();
            del_folder_manifest
                .record_entry(&file_path, blob.clone())
                .unwrap();
            let key = PayloadKey::generate().unwrap();
            let sealed_legacy = EncryptedWorkspaceManifest::seal(
                &ws_id,
                &del_folder_manifest,
                CipherSuite::Aes256Gcm,
                &key,
                b"legacy-ctx",
            )
            .unwrap();
            let reopened_legacy = sealed_legacy.open(&ws_id, &key, b"legacy-ctx").unwrap();
            assert_eq!(reopened_legacy, del_folder_manifest);

            assert_eq!(
                del_folder_manifest.delete_item(ManifestItemKind::Folder, legacy_dir, false),
                Err(ManifestMutationError::FolderNotEmpty {
                    child_file_count: 1,
                    child_folder_count: 0,
                    restricted_file_count: 0,
                })
            );
            let del_dir = del_folder_manifest
                .delete_item(ManifestItemKind::Folder, legacy_dir, true)
                .unwrap();
            assert_eq!(del_dir.deleted_folders, vec![legacy_dir.clone()]);
            assert_eq!(del_dir.unreferenced_blobs, vec![blob]);
            assert!(del_folder_manifest.entries.is_empty());
            assert!(del_folder_manifest.folders.is_empty());
            assert!(del_folder_manifest.validate().is_ok());
        }

        // Nested legacy implicit folders (`/CON/aux/doc.md` and `/CON/Sub/note.md`):
        // - Moving `/CON` directly into `/Archive` is rejected (reserved name at destination).
        // - Moving `/CON/Sub` into `/Archive` succeeds without inserting `/CON` into `folders`.
        // - Renaming `/CON` -> `SafeRoot` succeeds even while nested `/CON/aux/doc.md` exists,
        //   allowing subsequent remediation of `/SafeRoot/aux` -> `SafeAux`.
        let mut nested = WorkspaceManifest::new(ws_id, "LegacyNested", 1, now, now).unwrap();
        let blob_aux = OpaqueBlobName::random();
        let blob_sub = OpaqueBlobName::random();
        nested.add_folder("/Archive").unwrap();
        nested
            .record_entry("/CON/aux/doc.md", blob_aux.clone())
            .unwrap();
        nested
            .record_entry("/CON/Sub/note.md", blob_sub.clone())
            .unwrap();
        assert!(nested.validate().is_ok());

        let snapshot = nested.clone();
        assert_eq!(
            nested.move_item(ManifestItemKind::Folder, "/CON", "/Archive"),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(nested, snapshot);

        let moved_sub = nested
            .move_item(ManifestItemKind::Folder, "/CON/Sub", "/Archive")
            .unwrap();
        assert_eq!(moved_sub.destination_path, "/Archive/Sub");
        assert_eq!(nested.entries.get("/Archive/Sub/note.md"), Some(&blob_sub));
        assert!(!nested.folders.contains("/CON"));
        assert!(nested.validate().is_ok());

        let ren_con = nested
            .rename_item(ManifestItemKind::Folder, "/CON", "SafeRoot")
            .unwrap();
        assert_eq!(ren_con.new_path, "/SafeRoot");
        assert!(nested.folders.contains("/SafeRoot"));
        assert!(!nested.folders.contains("/SafeRoot/aux"));
        assert_eq!(nested.entries.get("/SafeRoot/aux/doc.md"), Some(&blob_aux));
        assert!(nested.validate().is_ok());

        let ren_aux = nested
            .rename_item(ManifestItemKind::Folder, "/SafeRoot/aux", "SafeAux")
            .unwrap();
        assert_eq!(ren_aux.new_path, "/SafeRoot/SafeAux");
        assert!(nested.folders.contains("/SafeRoot/SafeAux"));
        assert_eq!(
            nested.entries.get("/SafeRoot/SafeAux/doc.md"),
            Some(&blob_aux)
        );
        assert!(nested.validate().is_ok());
    }

    #[test]
    fn workspace_manifest_preserves_parent_only_on_last_child_and_avoids_spurious_v3_upgrade() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let blob_a = OpaqueBlobName::random();
        let blob_b = OpaqueBlobName::random();
        let blob_c = OpaqueBlobName::random();

        // 1. V1 manifest (`folders` empty): moving 1 of 2 files out of implicit `/Src` keeps
        //    `folders` empty (no V1 -> V3 upgrade); moving the LAST file preserves `/Src`.
        let mut v1_move = WorkspaceManifest::new(ws_id.clone(), "V1Move", 1, now, now).unwrap();
        v1_move.record_entry("/Src/a.md", blob_a.clone()).unwrap();
        v1_move.record_entry("/Src/b.md", blob_b.clone()).unwrap();
        v1_move.record_entry("/Dst/c.md", blob_c.clone()).unwrap();

        v1_move
            .move_item(ManifestItemKind::File, "/Src/a.md", "/Dst")
            .unwrap();
        assert!(v1_move.folders.is_empty());

        v1_move
            .move_item(ManifestItemKind::File, "/Src/b.md", "/Dst")
            .unwrap();
        assert!(v1_move.folders.contains("/Src"));
        assert_eq!(v1_move.folders.len(), 1);

        // 2. When an implicit parent still has a remaining child folder, removing its last file
        //    does NOT insert the parent into `folders`.
        let mut has_child_folder =
            WorkspaceManifest::new(ws_id.clone(), "ChildFolder", 1, now, now).unwrap();
        has_child_folder.folders.insert("/Src/Sub".to_owned());
        has_child_folder
            .record_entry("/Src/only.md", blob_a.clone())
            .unwrap();
        has_child_folder
            .delete_item(ManifestItemKind::File, "/Src/only.md", false)
            .unwrap();
        assert!(!has_child_folder.folders.contains("/Src"));
        assert!(has_child_folder.folders.contains("/Src/Sub"));

        // 3. At `MAX_WORKSPACE_MANIFEST_FOLDERS`, moving/deleting 1 of 2 files out of implicit
        //    `/Src` succeeds without `FolderCountExceeded`; moving/deleting the last file fails
        //    atomically with `FolderCountExceeded`.
        let mut full_move = WorkspaceManifest::new(ws_id.clone(), "FullMove", 1, now, now).unwrap();
        full_move.folders.insert("/Dst".to_owned());
        for i in 1..MAX_WORKSPACE_MANIFEST_FOLDERS {
            full_move.folders.insert(format!("/f{i}"));
        }
        assert_eq!(full_move.folders.len(), MAX_WORKSPACE_MANIFEST_FOLDERS);
        full_move
            .record_entry("/Src/first.md", blob_a.clone())
            .unwrap();
        full_move
            .record_entry("/Src/second.md", blob_b.clone())
            .unwrap();

        full_move
            .move_item(ManifestItemKind::File, "/Src/first.md", "/Dst")
            .unwrap();
        assert_eq!(full_move.entries.get("/Dst/first.md"), Some(&blob_a));
        assert!(!full_move.folders.contains("/Src"));

        let snapshot_move = full_move.clone();
        assert_eq!(
            full_move.move_item(ManifestItemKind::File, "/Src/second.md", "/Dst"),
            Err(ManifestMutationError::FolderCountExceeded)
        );
        assert_eq!(full_move, snapshot_move);

        let mut full_del = WorkspaceManifest::new(ws_id, "FullDel", 1, now, now).unwrap();
        for i in 0..MAX_WORKSPACE_MANIFEST_FOLDERS {
            full_del.folders.insert(format!("/f{i}"));
        }
        full_del.record_entry("/Src/first.md", blob_a).unwrap();
        full_del.record_entry("/Src/second.md", blob_b).unwrap();

        full_del
            .delete_item(ManifestItemKind::File, "/Src/first.md", false)
            .unwrap();
        assert!(!full_del.folders.contains("/Src"));

        let snapshot_del = full_del.clone();
        assert_eq!(
            full_del.delete_item(ManifestItemKind::File, "/Src/second.md", false),
            Err(ManifestMutationError::FolderCountExceeded)
        );
        assert_eq!(full_del, snapshot_del);
    }

    #[test]
    fn workspace_manifest_move_item_rejects_cycles_before_destination_existence_check() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let mut manifest = WorkspaceManifest::new(ws_id, "Cycle", 1, now, now).unwrap();
        manifest.add_folder("/A/B").unwrap();
        let snapshot = manifest.clone();

        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/A/B", "/A/B/NonExistentChild"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/A/B", "/A/B/C/D"),
            Err(ManifestMutationError::InvalidMoveTarget)
        );
        // Source existence still takes precedence over destination checks.
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/Missing", "/Missing/Child"),
            Err(ManifestMutationError::NotFound)
        );
        // Destination path syntax validation still takes precedence.
        assert_eq!(
            manifest.move_item(ManifestItemKind::Folder, "/A/B", "/A/B/bad/"),
            Err(ManifestMutationError::InvalidPath)
        );
        assert_eq!(manifest, snapshot);
    }

    #[test]
    fn pr186_review_atomic_res_shares_migration_restricted_count_and_redaction() {
        fn attr<'a>(m: &'a WorkspaceManifest, k: &str) -> Option<&'a str> {
            m.custom_attributes.get(k).map(String::as_str)
        }

        let now = Utc::now();
        let blob_shared = OpaqueBlobName::random();
        let mut manifest =
            WorkspaceManifest::new(WorkspaceId::random(), "Team", 1, now, now).unwrap();
        manifest.add_folder("/Finance/Q4").unwrap();
        manifest.add_folder("/Archive").unwrap();
        for (p, b) in [
            ("/Finance/Q4/Budget.md", OpaqueBlobName::random()),
            ("/Finance/Q4/Private.md", OpaqueBlobName::random()),
            ("/Finance/Q4/Shared.md", blob_shared.clone()),
            ("/Archive/SharedMirror.md", blob_shared),
        ] {
            manifest.record_entry(p, b).unwrap();
        }
        for (k, v) in [
            ("res:/Finance/Q4/Budget.md", "res_budget"),
            ("res:/Finance/Q4/Private.md", "res_private"),
            ("shares:res_private", "usr_alice,usr_bob"),
            ("res:/Finance/Q4/Shared.md", "res_shared"),
            ("res:/Archive/SharedMirror.md", "res_shared"),
            ("shares:res_shared", "usr_carol"),
        ] {
            manifest
                .custom_attributes
                .insert(k.to_owned(), v.to_owned());
        }

        // [M-2] Non-recursive delete reports restricted_file_count = 2 (Private.md + Shared.md).
        assert_eq!(
            manifest.delete_item(ManifestItemKind::Folder, "/Finance", false),
            Err(ManifestMutationError::FolderNotEmpty {
                child_file_count: 3,
                child_folder_count: 1,
                restricted_file_count: 2,
            })
        );

        // Case-only folder rename migrates `res:` atomically in 2 phases without clobbering.
        let ren = manifest
            .rename_item(ManifestItemKind::Folder, "/Finance", "finance")
            .unwrap();
        assert_eq!(
            attr(&manifest, "res:/finance/Q4/Budget.md"),
            Some("res_budget")
        );
        assert_eq!(attr(&manifest, "res:/Finance/Q4/Budget.md"), None);
        assert_eq!(
            attr(&manifest, "res:/finance/Q4/Private.md"),
            Some("res_private")
        );
        let ren_dbg = format!("{ren:?}");
        assert!(
            !ren_dbg.contains("Finance")
                && !ren_dbg.contains("finance")
                && !ren_dbg.contains("Budget")
        );

        // Move single file migrates `res:` atomically.
        let mv = manifest
            .move_item(ManifestItemKind::File, "/finance/Q4/Budget.md", "/Archive")
            .unwrap();
        assert_eq!(
            attr(&manifest, "res:/Archive/Budget.md"),
            Some("res_budget")
        );
        assert_eq!(attr(&manifest, "res:/finance/Q4/Budget.md"), None);
        let mv_dbg = format!("{mv:?}");
        assert!(!mv_dbg.contains("Archive") && !mv_dbg.contains("Budget"));

        // Recursive folder delete cleans `res:` + unreferenced `shares:res_private`,
        // while preserving `shares:res_shared` still referenced by `/Archive/SharedMirror.md`.
        let del = manifest
            .delete_item(ManifestItemKind::Folder, "/finance", true)
            .unwrap();
        assert_eq!(attr(&manifest, "res:/finance/Q4/Private.md"), None);
        assert_eq!(attr(&manifest, "shares:res_private"), None);
        assert_eq!(attr(&manifest, "res:/finance/Q4/Shared.md"), None);
        assert_eq!(attr(&manifest, "shares:res_shared"), Some("usr_carol"));
        let del_dbg = format!("{del:?}");
        assert!(!del_dbg.contains("finance") && !del_dbg.contains("Private"));
    }

    #[test]
    fn pr186_review_serde_ci_validation_and_record_entry_collisions() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let blob_a = OpaqueBlobName::random();
        let blob_b = OpaqueBlobName::random();

        // 1. [M-3] JSON Deserialize enforces `WorkspaceManifest::validate()`.
        let bad_json = serde_json::json!({
            "workspace_id": ws_id.as_str(),
            "display_name": "Team",
            "revision": 1,
            "created_at": now,
            "modified_at": now,
            "folders": ["/CON:ads"]
        })
        .to_string();
        assert!(serde_json::from_str::<WorkspaceManifest>(&bad_json).is_err());

        // 2. [M-4] ASCII case-insensitive duplicate folders & file/folder collisions rejected in validate() and Deserialize.
        let ci_dup_folders_json = serde_json::json!({
            "workspace_id": ws_id.as_str(),
            "display_name": "Team",
            "revision": 1,
            "created_at": now,
            "modified_at": now,
            "folders": ["/Reports", "/reports"]
        })
        .to_string();
        assert!(serde_json::from_str::<WorkspaceManifest>(&ci_dup_folders_json).is_err());

        let ci_file_folder_json = serde_json::json!({
            "workspace_id": ws_id.as_str(),
            "display_name": "Team",
            "revision": 1,
            "created_at": now,
            "modified_at": now,
            "entries": { "/reports": blob_a.as_str() },
            "folders": ["/Reports"]
        })
        .to_string();
        assert!(serde_json::from_str::<WorkspaceManifest>(&ci_file_folder_json).is_err());

        let ci_ancestor_json = serde_json::json!({
            "workspace_id": ws_id.as_str(),
            "display_name": "Team",
            "revision": 1,
            "created_at": now,
            "modified_at": now,
            "entries": { "/reports": blob_a.as_str() },
            "folders": ["/Reports/Q4"]
        })
        .to_string();
        assert!(serde_json::from_str::<WorkspaceManifest>(&ci_ancestor_json).is_err());

        let ci_entry_ancestor_folder_json = serde_json::json!({
            "workspace_id": ws_id.as_str(),
            "display_name": "Team",
            "revision": 1,
            "created_at": now,
            "modified_at": now,
            "entries": { "/reports/q4.md": blob_a.as_str() },
            "folders": ["/Reports"]
        })
        .to_string();
        assert!(serde_json::from_str::<WorkspaceManifest>(&ci_entry_ancestor_folder_json).is_err());

        // 3. Low: `record_entry()` rejects exact & case-insensitive file/folder & ancestor collisions.
        let mut rec_m = WorkspaceManifest::new(ws_id, "Record", 1, now, now).unwrap();
        let add_res = rec_m.add_folder("/Docs/Sub").unwrap();
        assert!(!format!("{add_res:?}").contains("Docs"));
        assert!(rec_m.record_entry("/Docs", blob_a.clone()).is_err());
        assert!(rec_m.record_entry("/docs", blob_a.clone()).is_err());
        assert!(rec_m.record_entry("/Docs/Sub", blob_a.clone()).is_err());
        assert!(rec_m.record_entry("/docs/file.md", blob_a.clone()).is_err());
        rec_m.record_entry("/Docs/file.md", blob_a).unwrap();
        assert!(
            rec_m
                .record_entry("/Docs/file.md/child.md", blob_b.clone())
                .is_err()
        );
        assert!(
            rec_m
                .record_entry("/docs/FILE.MD/child.md", blob_b)
                .is_err()
        );
    }

    #[test]
    fn pr186_review_folder_ancestor_case_collisions() {
        let ws_id = WorkspaceId::random();
        let now = Utc::now();
        let blob_a = OpaqueBlobName::random();

        for folders in [
            vec!["/Reports", "/reports/Q4"],
            vec!["/Reports/Q4", "/reports/Q3"],
        ] {
            let json = serde_json::json!({
                "workspace_id": ws_id.as_str(),
                "display_name": "Team",
                "revision": 1,
                "created_at": now,
                "modified_at": now,
                "entries": {},
                "folders": folders
            })
            .to_string();
            assert!(serde_json::from_str::<WorkspaceManifest>(&json).is_err());
        }

        let entry_vs_folder_anc = serde_json::json!({
            "workspace_id": ws_id.as_str(),
            "display_name": "Team",
            "revision": 1,
            "created_at": now,
            "modified_at": now,
            "entries": { "/reports/a.md": blob_a.as_str() },
            "folders": ["/Reports/Q4"]
        })
        .to_string();
        assert!(serde_json::from_str::<WorkspaceManifest>(&entry_vs_folder_anc).is_err());

        let valid_nested = serde_json::json!({
            "workspace_id": ws_id.as_str(),
            "display_name": "Team",
            "revision": 1,
            "created_at": now,
            "modified_at": now,
            "entries": {},
            "folders": ["/Reports", "/Reports/Q4"]
        })
        .to_string();
        assert!(serde_json::from_str::<WorkspaceManifest>(&valid_nested).is_ok());

        let mut rec_m = WorkspaceManifest::new(ws_id, "Record", 1, now, now).unwrap();
        rec_m.folders.insert("/Reports/Q4".to_owned());
        assert!(rec_m.record_entry("/reports/a.md", blob_a.clone()).is_err());
        rec_m.record_entry("/Reports/a.md", blob_a).unwrap();
    }
}
