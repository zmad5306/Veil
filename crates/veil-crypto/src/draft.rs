//! Post-quantum hybrid [`SealedDraft`] wire format and AEAD-encrypted [`DraftMetadata`]
//! for local crash-safe encrypted drafts (Story #188 / Epic #187).
//!
//! # Zero-Knowledge & Cryptographic Design
//! - **Strict domain separation**: Every `.vdraft` payload begins with [`VEIL_DRAFT_MAGIC`]
//!   (`VDRF`), carries an explicit [`SEALED_DRAFT_VERSION`], and binds canonical
//!   length-prefixed AAD prefixed with [`DRAFT_AAD_DOMAIN`] (`b"veil-v1-encrypted-draft\0"`)
//!   plus distinct per-stage purpose bytes (`0x01` DEK wrap, `0x02` metadata AEAD, `0x03`
//!   body AEAD). Draft envelopes and ciphertexts can never be confused with or transplanted
//!   into live [`crate::SealedBlob`], [`crate::FileKeyEnvelope`], or
//!   [`crate::WorkspaceKeyEnvelope`] records.
//! - **Per-snapshot DEK & Post-Quantum Hybrid KEM**: Every draft snapshot generates a fresh
//!   random 256-bit DEK directly inside a swap-pinned [`SecretBuffer`] registered with
//!   [`PurgeRegistry`] and guarded by an unconditional drop-purge guard. The DEK is wrapped
//!   to the local device's public key using Veil's hybrid `X25519 + ML-KEM-768` KEM
//!   ([`DraftRecipientPublicKey::Hybrid`]), with explicit classical `X25519` fallback strictly
//!   for legacy v1 devices ([`DraftRecipientPublicKey::ClassicalLegacyV1`]). Silent
//!   hybrid-to-classical downgrade is rejected fail-closed.
//! - **Strictly opaque outer header**: [`DraftHeader`] exposes ONLY 9 opaque fields
//!   (`format_version`, `draft_id`, `user_id`, `device_id`, `workspace_id`, `resource_id`,
//!   `updated_at`, `ciphertext_bytes`, `kem_algorithm`) — zero filenames, virtual paths,
//!   titles, or plaintext. All 9 outer header fields are authenticated via the DEK wrap AAD.
//! - **Direct `SecretBuffer` encryption & decryption**: Both 256-byte block-padded
//!   [`DraftMetadata`] and draft plaintext bytes are AEAD-encrypted and decrypted directly
//!   from/into page-isolated [`SecretBuffer`] instances (zero unzeroized heap-realloc
//!   plaintext staging copies).

use core::fmt;
use std::io::Read;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aead::{
    BULK_PAYLOAD_LOCK_POLICY, CipherSuite, KEY_LEN, NONCE_LEN, PayloadKey, TAG_LEN,
    ZeroizingPlaintext, decrypt_slice_to_secret_buffer, encrypt_bytes, inspect_header,
};
use crate::envelope::{
    EnvelopeScope, HybridClientKeyPair, HybridPublicKey, KEY_ENVELOPE_VERSION, KeyWrapAlgorithm,
    ML_KEM_768_CIPHERTEXT_LEN, WrapOptions, WrappedKeyEnvelope, X25519_PUBLIC_KEY_LEN,
    X25519PublicKey, X25519SecretKey, generate_symmetric_key, scrub_stack_frame,
    unwrap_key_hybrid_from_packed_v3_with_policy, unwrap_key_hybrid_with_policy,
    unwrap_key_with_policy, wrap_key_hybrid_with_options, wrap_key_with_options,
};
use crate::error::CryptoError;
use crate::memory::{MemoryLockPolicy, PurgeRegistry, Purgeable, SecretBuffer, SharedSecretHandle};
use crate::metadata::{
    MAX_ORIGINAL_FILENAME_BYTES, MAX_VIRTUAL_PATH_BYTES, MAX_VIRTUAL_PATH_SEGMENT_BYTES,
    MAX_VIRTUAL_PATH_SEGMENTS, contains_forbidden_control_or_bidi,
};

/// 4-byte wire magic prefix identifying an encrypted Veil local draft (`.vdraft`).
pub const VEIL_DRAFT_MAGIC: [u8; 4] = *b"VDRF";

/// Current binary wire format version for [`SealedDraft`].
pub const SEALED_DRAFT_VERSION: u16 = 1;

/// Canonical domain-separation prefix bound into all draft AEAD and KEM wrap AADs.
pub const DRAFT_AAD_DOMAIN: &[u8] = b"veil-v1-encrypted-draft\0";

/// Canonical prefix for deterministically derived opaque draft identifiers (`drf_<64-hex>`).
pub const OPAQUE_DRAFT_ID_PREFIX: &str = "drf_";

/// Maximum byte length of opaque identifiers in [`DraftHeader`] and [`DraftMetadata::base_blob_id`].
pub const MAX_DRAFT_OPAQUE_ID_LEN: usize = 128;

/// Maximum draft plaintext byte length (126 MiB, matching Veil Desktop's upload document cap).
pub const MAX_DRAFT_PLAINTEXT_BYTES: usize = 126 * 1024 * 1024;

/// Maximum wire byte length of encrypted [`DraftMetadata`] (64 KiB).
pub const MAX_ENCRYPTED_DRAFT_METADATA_LEN: usize = 64 * 1024;

/// Maximum wire byte length of encrypted draft body stream (126 MiB + 1 MiB AEAD framing headroom).
pub const MAX_ENCRYPTED_DRAFT_BODY_LEN: usize = MAX_DRAFT_PLAINTEXT_BYTES + 1024 * 1024;

/// Maximum total `.vdraft` wire size (128 MiB, matching `MAX_DOCUMENT_BLOB_BYTES`).
pub const MAX_SEALED_DRAFT_WIRE_BYTES: usize = 128 * 1024 * 1024;

/// Maximum byte length of the serialized outer [`DraftHeader`] prefix:
/// `magic(4) + format_version(2) + kem_algorithm(1) + 5 * (len(2) + 128) + updated_at(12) + ciphertext_bytes(8)`.
pub const MAX_DRAFT_HEADER_WIRE_BYTES: usize =
    4 + 2 + 1 + 5 * (2 + MAX_DRAFT_OPAQUE_ID_LEN) + 12 + 8;

const DRAFT_ID_DERIVE_DOMAIN: &[u8] = b"veil-v1-encrypted-draft-id\0";
const OPAQUE_DRAFT_ID_LEN: usize = OPAQUE_DRAFT_ID_PREFIX.len() + 64;
const DRAFT_METADATA_PADDING_BLOCK: usize = 256;
const INNER_DRAFT_METADATA_VERSION: u8 = 1;
const DRAFT_AAD_PURPOSE_WRAP_DEK: u8 = 0x01;
const DRAFT_AAD_PURPOSE_METADATA: u8 = 0x02;
const DRAFT_AAD_PURPOSE_BODY: u8 = 0x03;
const WRAPPED_DEK_CIPHERTEXT_LEN: usize = KEY_LEN + TAG_LEN;
const DRAFT_ENVELOPE_KEY_VERSION: u32 = 1;

/// Deterministically derives an opaque, filesystem-safe draft identifier (`drf_<64-lowercase-hex>`)
/// via domain-separated canonical length-prefixed `SHA-256` over
/// `(user_id, device_id, workspace_id, resource_id)`.
///
/// Contains ZERO filenames, virtual paths, titles, or plaintext.
pub fn derive_opaque_draft_id(
    user_id: &str,
    device_id: &str,
    workspace_id: &str,
    resource_id: &str,
) -> Result<String, CryptoError> {
    validate_opaque_id("user_id", user_id)?;
    validate_opaque_id("device_id", device_id)?;
    validate_opaque_id("workspace_id", workspace_id)?;
    validate_opaque_id("resource_id", resource_id)?;

    let mut hasher = Sha256::new();
    hasher.update(DRAFT_ID_DERIVE_DOMAIN);
    for field in [user_id, device_id, workspace_id, resource_id] {
        let len = u64::try_from(field.len()).map_err(|_| {
            CryptoError::InvalidMetadata("opaque identifier length overflows u64".to_owned())
        })?;
        hasher.update(len.to_be_bytes());
        hasher.update(field.as_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(format!("{OPAQUE_DRAFT_ID_PREFIX}{}", hex::encode(digest)))
}

/// Returns `true` iff `id` is a valid canonical opaque draft identifier (`drf_<64-lowercase-hex>`).
#[must_use]
pub fn is_valid_opaque_draft_id(id: &str) -> bool {
    if id.len() != OPAQUE_DRAFT_ID_LEN {
        return false;
    }
    let Some(hex_part) = id.strip_prefix(OPAQUE_DRAFT_ID_PREFIX) else {
        return false;
    };
    hex_part
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Editor surface that originated a locally autosaved encrypted draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum DraftEditorKind {
    /// Basic text / fallback editor.
    Basic = 1,
    /// Sandboxed `LibreOfficeKit` rich office document editor (`.docx`, `.xlsx`, `.pptx`).
    RichOffice = 2,
    /// Collectives-compatible Markdown wiki editor (`.md`).
    MarkdownWiki = 3,
}

impl DraftEditorKind {
    /// Returns the compact wire identifier for this editor kind.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Resolves a [`DraftEditorKind`] from its compact wire identifier.
    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Basic),
            2 => Some(Self::RichOffice),
            3 => Some(Self::MarkdownWiki),
            _ => None,
        }
    }

    /// Returns the canonical lowercase string label for this editor kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::RichOffice => "rich_office",
            Self::MarkdownWiki => "markdown_wiki",
        }
    }
}

impl fmt::Display for DraftEditorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strictly opaque identity scope bound into every [`SealedDraft`] outer header and AAD.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DraftScope {
    /// Deterministic opaque draft identifier (typically `drf_<64-lowercase-hex>`).
    pub draft_id: String,
    /// Authenticated user opaque identifier.
    pub user_id: String,
    /// Enrolled local device opaque identifier.
    pub device_id: String,
    /// Workspace opaque identifier.
    pub workspace_id: String,
    /// Document resource opaque identifier.
    pub resource_id: String,
}

impl DraftScope {
    /// Constructs a validated [`DraftScope`] with a deterministically derived `draft_id`
    /// (`drf_<64-lowercase-hex>`).
    pub fn new(
        user_id: impl Into<String>,
        device_id: impl Into<String>,
        workspace_id: impl Into<String>,
        resource_id: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let user_id = user_id.into();
        let device_id = device_id.into();
        let workspace_id = workspace_id.into();
        let resource_id = resource_id.into();
        let draft_id = derive_opaque_draft_id(&user_id, &device_id, &workspace_id, &resource_id)?;
        let scope = Self {
            draft_id,
            user_id,
            device_id,
            workspace_id,
            resource_id,
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Constructs a validated [`DraftScope`] with an explicit caller-supplied opaque `draft_id`.
    pub fn with_draft_id(
        draft_id: impl Into<String>,
        user_id: impl Into<String>,
        device_id: impl Into<String>,
        workspace_id: impl Into<String>,
        resource_id: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let scope = Self {
            draft_id: draft_id.into(),
            user_id: user_id.into(),
            device_id: device_id.into(),
            workspace_id: workspace_id.into(),
            resource_id: resource_id.into(),
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Validates all 5 opaque identifiers against Veil's strict ASCII identifier grammar.
    pub fn validate(&self) -> Result<(), CryptoError> {
        validate_opaque_id("draft_id", &self.draft_id)?;
        validate_opaque_id("user_id", &self.user_id)?;
        validate_opaque_id("device_id", &self.device_id)?;
        validate_opaque_id("workspace_id", &self.workspace_id)?;
        validate_opaque_id("resource_id", &self.resource_id)?;
        Ok(())
    }
}

/// Strictly opaque unencrypted outer header of a [`SealedDraft`] (`.vdraft`) file.
///
/// Exposes ONLY the 9 opaque routing/lifecycle fields required to index, scope, expire,
/// and verify a local draft without unlocking the device vault — ZERO filenames, virtual
/// paths, titles, or plaintext. Every field in [`DraftHeader`] is authenticated via the
/// DEK wrap AAD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftHeader {
    /// Binary wire format version ([`SEALED_DRAFT_VERSION`]).
    pub format_version: u16,
    /// Opaque draft identifier.
    pub draft_id: String,
    /// Opaque user identifier.
    pub user_id: String,
    /// Opaque local device identifier.
    pub device_id: String,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque document resource identifier.
    pub resource_id: String,
    /// UTC timestamp when this encrypted draft snapshot was persisted.
    pub updated_at: DateTime<Utc>,
    /// Combined byte length of `encrypted_metadata` + `encrypted_body`.
    pub ciphertext_bytes: u64,
    /// Asymmetric KEM key-wrapping algorithm protecting the per-snapshot DEK.
    pub kem_algorithm: KeyWrapAlgorithm,
}

impl DraftHeader {
    /// Validates all fields of this outer header.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.format_version != SEALED_DRAFT_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported SealedDraft format version v{}",
                self.format_version
            )));
        }
        validate_opaque_id("draft_id", &self.draft_id)?;
        validate_opaque_id("user_id", &self.user_id)?;
        validate_opaque_id("device_id", &self.device_id)?;
        validate_opaque_id("workspace_id", &self.workspace_id)?;
        validate_opaque_id("resource_id", &self.resource_id)?;
        if self.ciphertext_bytes == 0 {
            return Err(CryptoError::MalformedStream(
                "SealedDraft header ciphertext_bytes must be non-zero".to_owned(),
            ));
        }
        let max_combined = u64::try_from(
            MAX_ENCRYPTED_DRAFT_METADATA_LEN.saturating_add(MAX_ENCRYPTED_DRAFT_BODY_LEN),
        )
        .unwrap_or(u64::MAX);
        if self.ciphertext_bytes > max_combined {
            return Err(CryptoError::MalformedStream(format!(
                "SealedDraft header ciphertext_bytes ({}) exceeds maximum ({max_combined})",
                self.ciphertext_bytes
            )));
        }
        Ok(())
    }

    /// Extracts the [`DraftScope`] encoded in this header.
    #[must_use]
    pub fn scope(&self) -> DraftScope {
        DraftScope {
            draft_id: self.draft_id.clone(),
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            workspace_id: self.workspace_id.clone(),
            resource_id: self.resource_id.clone(),
        }
    }
}

/// Sensitive inner draft metadata that is ALWAYS AEAD-encrypted inside a [`SealedDraft`].
///
/// Redacts all sensitive fields in [`fmt::Debug`], implements [`Zeroize`], scrubs in [`Drop`],
/// implements [`ZeroizeOnDrop`], and registers cleanly with [`PurgeRegistry`] via [`Purgeable`].
#[derive(Clone, PartialEq, Eq)]
pub struct DraftMetadata {
    /// Normalized virtual workspace path (e.g., `/Finance/Q4-Report.docx`).
    pub virtual_path: String,
    /// Original human-readable filename (e.g., `Q4-Report.docx`).
    pub original_filename: String,
    /// Editor surface that created this draft snapshot.
    pub editor_kind: DraftEditorKind,
    /// Optional opaque blob identifier of the live document revision this draft was based on.
    pub base_blob_id: Option<String>,
    /// Live document revision number when the draft diverged.
    pub base_blob_version: u64,
    /// Workspace/document key version active when the draft diverged.
    pub base_key_version: u32,
    /// UTC timestamp when the user's buffer snapshot was captured.
    pub saved_at: DateTime<Utc>,
    /// `SHA-256` digest of the raw unencrypted draft plaintext bytes.
    pub plaintext_sha256: [u8; 32],
    /// Exact byte length of the raw unencrypted draft plaintext.
    pub plaintext_bytes: u64,
}

impl DraftMetadata {
    /// Constructs and validates a [`DraftMetadata`] record.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        virtual_path: impl Into<String>,
        original_filename: impl Into<String>,
        editor_kind: DraftEditorKind,
        base_blob_id: Option<String>,
        base_blob_version: u64,
        base_key_version: u32,
        saved_at: DateTime<Utc>,
        plaintext_sha256: [u8; 32],
        plaintext_bytes: u64,
    ) -> Result<Self, CryptoError> {
        let metadata = Self {
            virtual_path: virtual_path.into(),
            original_filename: original_filename.into(),
            editor_kind,
            base_blob_id,
            base_blob_version,
            base_key_version,
            saved_at,
            plaintext_sha256,
            plaintext_bytes,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    /// Constructs and validates a [`DraftMetadata`] record directly from a live
    /// [`SecretBuffer`] plaintext, automatically computing `plaintext_sha256` (with stack
    /// frame scrubbing) and `plaintext_bytes`.
    #[allow(clippy::too_many_arguments)]
    pub fn for_plaintext(
        virtual_path: impl Into<String>,
        original_filename: impl Into<String>,
        editor_kind: DraftEditorKind,
        base_blob_id: Option<String>,
        base_blob_version: u64,
        base_key_version: u32,
        saved_at: DateTime<Utc>,
        plaintext: &SecretBuffer,
    ) -> Result<Self, CryptoError> {
        let slice = plaintext.try_as_slice()?;
        let plaintext_bytes = u64::try_from(slice.len()).map_err(|_| {
            CryptoError::InvalidMetadata("draft plaintext length overflows u64".to_owned())
        })?;
        let plaintext_sha256 = sha256_and_scrub(slice);
        Self::new(
            virtual_path,
            original_filename,
            editor_kind,
            base_blob_id,
            base_blob_version,
            base_key_version,
            saved_at,
            plaintext_sha256,
            plaintext_bytes,
        )
    }

    /// Validates every field of this metadata record without leaking sensitive values in errors.
    pub fn validate(&self) -> Result<(), CryptoError> {
        validate_virtual_path(&self.virtual_path)?;
        validate_original_filename(&self.original_filename)?;
        if let Some(ref blob_id) = self.base_blob_id {
            validate_opaque_id("base_blob_id", blob_id)?;
        }
        let max_bytes = u64::try_from(MAX_DRAFT_PLAINTEXT_BYTES).unwrap_or(u64::MAX);
        if self.plaintext_bytes > max_bytes {
            return Err(CryptoError::InvalidMetadata(format!(
                "draft plaintext_bytes ({}) exceeds maximum ({MAX_DRAFT_PLAINTEXT_BYTES})",
                self.plaintext_bytes
            )));
        }
        Ok(())
    }
}

impl Zeroize for DraftMetadata {
    fn zeroize(&mut self) {
        self.virtual_path.zeroize();
        self.original_filename.zeroize();
        self.editor_kind = DraftEditorKind::Basic;
        if let Some(ref mut blob_id) = self.base_blob_id {
            blob_id.zeroize();
        }
        self.base_blob_id = None;
        self.base_blob_version.zeroize();
        self.base_key_version.zeroize();
        self.saved_at = DateTime::UNIX_EPOCH;
        self.plaintext_sha256.zeroize();
        self.plaintext_bytes.zeroize();
    }
}

impl Drop for DraftMetadata {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DraftMetadata {}

impl Purgeable for DraftMetadata {
    fn purge(&mut self) {
        self.zeroize();
    }

    fn is_purged(&self) -> bool {
        self.virtual_path.is_empty()
            && self.original_filename.is_empty()
            && self.base_blob_id.is_none()
            && self.base_blob_version == 0
            && self.base_key_version == 0
            && self.saved_at == DateTime::UNIX_EPOCH
            && self.plaintext_sha256 == [0u8; 32]
            && self.plaintext_bytes == 0
    }
}

impl fmt::Debug for DraftMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DraftMetadata")
            .field("virtual_path", &"[REDACTED]")
            .field("original_filename", &"[REDACTED]")
            .field("editor_kind", &self.editor_kind)
            .field("has_base_blob_id", &self.base_blob_id.is_some())
            .field("base_blob_version", &self.base_blob_version)
            .field("base_key_version", &self.base_key_version)
            .field("saved_at", &self.saved_at)
            .field("plaintext_sha256", &"[REDACTED]")
            .field("plaintext_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Recipient device public key used when sealing a [`SealedDraft`].
///
/// Explicitly separates post-quantum hybrid (`X25519 + ML-KEM-768`) recipients from
/// legacy v1 classical (`X25519`) devices so callers can never silently downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftRecipientPublicKey<'a> {
    /// Post-quantum hybrid `X25519 + ML-KEM-768` device public key (recommended default).
    Hybrid(&'a HybridPublicKey),
    /// Legacy v1 classical `X25519` device public key.
    ClassicalLegacyV1(&'a X25519PublicKey),
}

impl DraftRecipientPublicKey<'_> {
    /// Returns `true` iff this recipient key uses post-quantum hybrid `X25519 + ML-KEM-768`.
    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
}

/// Local unlocked device private keypair used when opening a [`SealedDraft`].
///
/// Enforces strict algorithm parity (no silent hybrid-to-classical downgrade) and redacts
/// all key material in [`fmt::Debug`].
#[derive(Clone, Copy)]
pub enum DraftDeviceKeyPair<'a> {
    /// Post-quantum hybrid `X25519 + ML-KEM-768` device keypair (Keystore v2).
    Hybrid(&'a HybridClientKeyPair),
    /// Post-quantum hybrid `X25519 + ML-KEM-768` device keypair backed by Keystore v3's
    /// single 128-byte packed swap-pinned [`SecretBuffer`] (`X25519 || ML-KEM d||z || Ed25519`).
    HybridPackedV3(&'a SecretBuffer),
    /// Legacy v1 classical `X25519` device secret key.
    ClassicalLegacyV1(&'a X25519SecretKey),
}

impl DraftDeviceKeyPair<'_> {
    /// Returns `true` iff this device keypair is post-quantum hybrid `X25519 + ML-KEM-768`.
    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_) | Self::HybridPackedV3(_))
    }

    /// Returns the [`MemoryLockPolicy`] configured on the underlying secret key material.
    #[must_use]
    pub fn policy(&self) -> MemoryLockPolicy {
        match self {
            Self::Hybrid(kp) => kp.policy(),
            Self::HybridPackedV3(packed) => packed.policy(),
            Self::ClassicalLegacyV1(sk) => sk.policy(),
        }
    }
}

impl fmt::Debug for DraftDeviceKeyPair<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hybrid(kp) => f
                .debug_struct("DraftDeviceKeyPair::Hybrid")
                .field("is_locked", &kp.is_locked())
                .field("is_purged", &kp.is_purged())
                .finish(),
            Self::HybridPackedV3(packed) => f
                .debug_struct("DraftDeviceKeyPair::HybridPackedV3")
                .field("is_locked", &packed.is_locked())
                .field("is_purged", &packed.is_purged())
                .finish(),
            Self::ClassicalLegacyV1(sk) => f
                .debug_struct("DraftDeviceKeyPair::ClassicalLegacyV1")
                .field("is_locked", &sk.is_locked())
                .field("is_purged", &sk.is_purged())
                .finish(),
        }
    }
}

/// Decrypted draft returned by [`SealedDraft::open`].
///
/// Owns the verified outer [`DraftHeader`], decrypted [`DraftMetadata`], and decrypted
/// [`ZeroizingPlaintext`] (`SecretBuffer`). Scrubs all sensitive metadata and plaintext bytes
/// on [`Drop`] and via [`Purgeable`] / [`PurgeRegistry`].
pub struct OpenedDraft {
    /// Verified opaque outer header.
    pub header: DraftHeader,
    /// Decrypted and validated inner draft metadata.
    pub metadata: DraftMetadata,
    /// Decrypted draft plaintext inside a page-isolated, core-dump-excluded [`SecretBuffer`].
    pub plaintext: ZeroizingPlaintext,
}

impl Zeroize for OpenedDraft {
    fn zeroize(&mut self) {
        self.metadata.zeroize();
        self.plaintext.purge();
    }
}

impl Drop for OpenedDraft {
    fn drop(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for OpenedDraft {}

impl Purgeable for OpenedDraft {
    fn purge(&mut self) {
        self.metadata.purge();
        self.plaintext.purge();
    }

    fn is_purged(&self) -> bool {
        self.metadata.is_purged() && self.plaintext.is_purged()
    }
}

impl fmt::Debug for OpenedDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedDraft")
            .field("header", &self.header)
            .field("metadata", &self.metadata)
            .field("plaintext", &self.plaintext)
            .finish()
    }
}

/// Encrypted, self-contained local draft container (`.vdraft`) safe for disk persistence.
///
/// Contains strictly opaque outer routing metadata, the KEM-wrapped per-snapshot 256-bit DEK,
/// AEAD-encrypted [`DraftMetadata`], and AEAD-encrypted draft body — ZERO plaintext,
/// filenames, virtual paths, or raw key material.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedDraft {
    header: DraftHeader,
    wrapped_dek: WrappedKeyEnvelope,
    encrypted_metadata: Vec<u8>,
    encrypted_body: Vec<u8>,
}

impl fmt::Debug for SealedDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedDraft")
            .field("header", &self.header)
            .field("wrapped_dek_algorithm", &self.wrapped_dek.algorithm)
            .field("wrapped_dek_key_version", &self.wrapped_dek.key_version)
            .field("encrypted_metadata_bytes", &self.encrypted_metadata.len())
            .field("encrypted_body_bytes", &self.encrypted_body.len())
            .finish()
    }
}

/// RAII guard ensuring an ephemeral registered DEK is unconditionally purged before returning
/// from `seal` or `open` on both success and error paths.
struct PurgeOnDropGuard<'a, T: Purgeable> {
    handle: &'a SharedSecretHandle<T>,
}

impl<T: Purgeable> Drop for PurgeOnDropGuard<'_, T> {
    fn drop(&mut self) {
        self.handle.purge_now();
    }
}

impl SealedDraft {
    /// Seals `metadata` and `plaintext` into an authenticated, domain-separated [`SealedDraft`]
    /// bound to `scope`, wrapped to `recipient` with a fresh random 256-bit DEK inside a
    /// swap-pinned [`SecretBuffer`] registered with `purge_registry`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        scope: &DraftScope,
        metadata: &DraftMetadata,
        plaintext: &SecretBuffer,
        recipient: DraftRecipientPublicKey<'_>,
        cipher_suite: CipherSuite,
        updated_at: DateTime<Utc>,
        dek_policy: MemoryLockPolicy,
        purge_registry: &PurgeRegistry,
    ) -> Result<Self, CryptoError> {
        scope.validate()?;
        metadata.validate()?;
        let plaintext_slice = validate_plaintext_matches_metadata(plaintext, metadata)?;

        let kem_algorithm = match recipient {
            DraftRecipientPublicKey::Hybrid(_) => {
                KeyWrapAlgorithm::hybrid_for_cipher_suite(cipher_suite)
            }
            DraftRecipientPublicKey::ClassicalLegacyV1(_) => {
                KeyWrapAlgorithm::classical_for_cipher_suite(cipher_suite)
            }
        };

        // Generate a fresh per-snapshot 256-bit DEK inside a swap-pinned SecretBuffer,
        // register it with PurgeRegistry, and guarantee immediate purge on every exit path.
        let dek = PayloadKey::from_secret_buffer(generate_symmetric_key(dek_policy)?)?;
        let dek_handle = purge_registry.register_secret(dek);
        let _dek_guard = PurgeOnDropGuard {
            handle: &dek_handle,
        };

        let meta_aad = build_metadata_aad(SEALED_DRAFT_VERSION, scope)?;
        let mut padded_meta = serialize_and_pad_draft_metadata(metadata, BULK_PAYLOAD_LOCK_POLICY)?;
        let encrypted_metadata_res = dek_handle
            .with_lock(|key| encrypt_bytes(cipher_suite, key, &meta_aad, padded_meta.as_slice()));
        padded_meta.purge();
        let encrypted_metadata = encrypted_metadata_res?;
        if encrypted_metadata.is_empty()
            || encrypted_metadata.len() > MAX_ENCRYPTED_DRAFT_METADATA_LEN
        {
            return Err(CryptoError::InvalidMetadata(format!(
                "encrypted DraftMetadata length ({}) exceeds maximum ({MAX_ENCRYPTED_DRAFT_METADATA_LEN})",
                encrypted_metadata.len()
            )));
        }

        let meta_digest: [u8; 32] = Sha256::digest(&encrypted_metadata).into();
        let body_aad = build_body_aad(SEALED_DRAFT_VERSION, scope, &meta_digest)?;
        let encrypted_body = dek_handle
            .with_lock(|key| encrypt_bytes(cipher_suite, key, &body_aad, plaintext_slice))?;
        if encrypted_body.is_empty() || encrypted_body.len() > MAX_ENCRYPTED_DRAFT_BODY_LEN {
            return Err(CryptoError::MalformedStream(format!(
                "encrypted draft body length ({}) exceeds maximum ({MAX_ENCRYPTED_DRAFT_BODY_LEN})",
                encrypted_body.len()
            )));
        }

        let ciphertext_bytes =
            checked_ciphertext_total(encrypted_metadata.len(), encrypted_body.len())?;
        let header = DraftHeader {
            format_version: SEALED_DRAFT_VERSION,
            draft_id: scope.draft_id.clone(),
            user_id: scope.user_id.clone(),
            device_id: scope.device_id.clone(),
            workspace_id: scope.workspace_id.clone(),
            resource_id: scope.resource_id.clone(),
            updated_at,
            ciphertext_bytes,
            kem_algorithm,
        };
        header.validate()?;

        let wrap_aad = build_dek_wrap_aad(&header)?;
        let wrap_options = WrapOptions {
            algorithm: kem_algorithm,
            scope: EnvelopeScope::File,
            key_version: DRAFT_ENVELOPE_KEY_VERSION,
            aad: &wrap_aad,
            lock_policy: Some(dek_policy),
        };
        let wrapped_dek = dek_handle.with_lock(|key| match recipient {
            DraftRecipientPublicKey::Hybrid(pk) => {
                wrap_key_hybrid_with_options(key.as_secret_buffer(), pk, wrap_options)
            }
            DraftRecipientPublicKey::ClassicalLegacyV1(pk) => {
                wrap_key_with_options(key.as_secret_buffer(), pk, wrap_options)
            }
        })?;

        let sealed = Self {
            header,
            wrapped_dek,
            encrypted_metadata,
            encrypted_body,
        };
        let wire_len = sealed.encoded_wire_len()?;
        if wire_len > MAX_SEALED_DRAFT_WIRE_BYTES {
            return Err(CryptoError::MalformedStream(format!(
                "SealedDraft wire length ({wire_len}) exceeds maximum ({MAX_SEALED_DRAFT_WIRE_BYTES})"
            )));
        }
        Ok(sealed)
    }

    /// Authenticates and decrypts this [`SealedDraft`] against `expected_scope` using
    /// `device_keypair`, enforcing strict anti-downgrade parity and scrubbing the ephemeral
    /// DEK before returning [`OpenedDraft`].
    pub fn open(
        &self,
        expected_scope: &DraftScope,
        device_keypair: DraftDeviceKeyPair<'_>,
        purge_registry: &PurgeRegistry,
    ) -> Result<OpenedDraft, CryptoError> {
        self.validate_open_preconditions(expected_scope, device_keypair)?;

        // Construct the wrap AAD strictly from `expected_scope` + authenticated header fields.
        let expected_header = DraftHeader {
            format_version: self.header.format_version,
            draft_id: expected_scope.draft_id.clone(),
            user_id: expected_scope.user_id.clone(),
            device_id: expected_scope.device_id.clone(),
            workspace_id: expected_scope.workspace_id.clone(),
            resource_id: expected_scope.resource_id.clone(),
            updated_at: self.header.updated_at,
            ciphertext_bytes: self.header.ciphertext_bytes,
            kem_algorithm: self.header.kem_algorithm,
        };
        let wrap_aad = build_dek_wrap_aad(&expected_header)?;

        let dek_policy = device_keypair.policy();
        let dek_buf = match device_keypair {
            DraftDeviceKeyPair::Hybrid(kp) => {
                unwrap_key_hybrid_with_policy(&self.wrapped_dek, kp, &wrap_aad, dek_policy)?
            }
            DraftDeviceKeyPair::HybridPackedV3(packed) => {
                unwrap_key_hybrid_from_packed_v3_with_policy(
                    &self.wrapped_dek,
                    packed,
                    &wrap_aad,
                    dek_policy,
                )?
            }
            DraftDeviceKeyPair::ClassicalLegacyV1(sk) => {
                unwrap_key_with_policy(&self.wrapped_dek, sk, &wrap_aad, dek_policy)?
            }
        };
        let dek = PayloadKey::from_secret_buffer(dek_buf)?;
        let dek_handle = purge_registry.register_secret(dek);
        let _dek_guard = PurgeOnDropGuard {
            handle: &dek_handle,
        };

        let meta_aad = build_metadata_aad(self.header.format_version, expected_scope)?;
        let mut decrypted_meta = dek_handle.with_lock(|key| {
            decrypt_slice_to_secret_buffer(key, &meta_aad, &self.encrypted_metadata)
        })?;
        let decoded_meta_res = unpad_and_decode_draft_metadata(decrypted_meta.as_slice());
        decrypted_meta.purge();
        let metadata = decoded_meta_res?;

        let meta_digest: [u8; 32] = Sha256::digest(&self.encrypted_metadata).into();
        let body_aad = build_body_aad(self.header.format_version, expected_scope, &meta_digest)?;
        let plaintext = dek_handle.with_lock(|key| {
            decrypt_slice_to_secret_buffer(key, &body_aad, &self.encrypted_body)
        })?;

        verify_opened_plaintext_digest(&plaintext, &metadata)?;
        Ok(OpenedDraft {
            header: self.header.clone(),
            metadata,
            plaintext,
        })
    }

    fn validate_open_preconditions(
        &self,
        expected_scope: &DraftScope,
        device_keypair: DraftDeviceKeyPair<'_>,
    ) -> Result<(), CryptoError> {
        expected_scope.validate()?;
        self.header.validate()?;

        if self.header.draft_id != expected_scope.draft_id
            || self.header.user_id != expected_scope.user_id
            || self.header.device_id != expected_scope.device_id
            || self.header.workspace_id != expected_scope.workspace_id
            || self.header.resource_id != expected_scope.resource_id
        {
            return Err(CryptoError::EnvelopeValidationFailed(
                "SealedDraft header scope does not match expected draft scope".to_owned(),
            ));
        }

        // Strict anti-downgrade enforcement: hybrid device keypairs refuse classical drafts
        // and legacy classical keypairs refuse hybrid drafts.
        if device_keypair.is_hybrid() != self.header.kem_algorithm.is_hybrid() {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "SealedDraft KEM algorithm `{}` is incompatible with local device key posture",
                self.header.kem_algorithm
            )));
        }

        if self.wrapped_dek.envelope_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported wrapped DEK envelope version v{}",
                self.wrapped_dek.envelope_version
            )));
        }
        if self.wrapped_dek.algorithm != self.header.kem_algorithm {
            return Err(CryptoError::EnvelopeValidationFailed(
                "SealedDraft wrapped DEK algorithm does not match outer header".to_owned(),
            ));
        }
        if self.wrapped_dek.scope != EnvelopeScope::File
            || self.wrapped_dek.key_version != DRAFT_ENVELOPE_KEY_VERSION
        {
            return Err(CryptoError::EnvelopeValidationFailed(
                "SealedDraft wrapped DEK scope/key_version failed validation".to_owned(),
            ));
        }
        if self.encrypted_metadata.is_empty()
            || self.encrypted_metadata.len() > MAX_ENCRYPTED_DRAFT_METADATA_LEN
            || self.encrypted_body.is_empty()
            || self.encrypted_body.len() > MAX_ENCRYPTED_DRAFT_BODY_LEN
        {
            return Err(CryptoError::MalformedStream(
                "SealedDraft ciphertext lengths are out of bounds".to_owned(),
            ));
        }
        let expected_ct_bytes =
            checked_ciphertext_total(self.encrypted_metadata.len(), self.encrypted_body.len())?;
        if expected_ct_bytes != self.header.ciphertext_bytes {
            return Err(CryptoError::EnvelopeValidationFailed(
                "SealedDraft ciphertext_bytes does not match encrypted payload lengths".to_owned(),
            ));
        }
        let expected_suite = expected_cipher_suite_for_kem(self.header.kem_algorithm);
        let meta_stream_header = inspect_header(&self.encrypted_metadata)?;
        if meta_stream_header.cipher_suite != expected_suite {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "SealedDraft encrypted metadata cipher suite `{}` does not match header KEM algorithm `{}`",
                meta_stream_header.cipher_suite, self.header.kem_algorithm
            )));
        }
        let body_stream_header = inspect_header(&self.encrypted_body)?;
        if body_stream_header.cipher_suite != expected_suite {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "SealedDraft encrypted body cipher suite `{}` does not match header KEM algorithm `{}`",
                body_stream_header.cipher_suite, self.header.kem_algorithm
            )));
        }
        Ok(())
    }

    /// Returns the strictly opaque outer [`DraftHeader`].
    #[must_use]
    pub const fn header(&self) -> &DraftHeader {
        &self.header
    }

    /// Returns the non-secret wrapped DEK envelope (public ephemeral key, optional
    /// `ML-KEM-768` ciphertext, nonce, and AEAD-wrapped DEK ciphertext).
    #[must_use]
    pub const fn wrapped_dek(&self) -> &WrappedKeyEnvelope {
        &self.wrapped_dek
    }

    /// Returns the canonical non-secret DEK wrap AAD bound to this draft's outer header.
    #[must_use]
    pub fn dek_wrap_aad(&self) -> Vec<u8> {
        build_dek_wrap_aad(&self.header).unwrap_or_default()
    }

    /// Serializes this [`SealedDraft`] into its canonical big-endian binary `.vdraft` wire format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.header.validate()?;
        self.validate_wire_components()?;

        let total_len = self.encoded_wire_len()?;
        if total_len > MAX_SEALED_DRAFT_WIRE_BYTES {
            return Err(CryptoError::MalformedStream(format!(
                "SealedDraft wire length ({total_len}) exceeds maximum ({MAX_SEALED_DRAFT_WIRE_BYTES})"
            )));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&VEIL_DRAFT_MAGIC);
        out.extend_from_slice(&self.header.format_version.to_be_bytes());
        out.push(self.header.kem_algorithm.id());
        write_u16_len_prefixed_str(&mut out, &self.header.draft_id)?;
        write_u16_len_prefixed_str(&mut out, &self.header.user_id)?;
        write_u16_len_prefixed_str(&mut out, &self.header.device_id)?;
        write_u16_len_prefixed_str(&mut out, &self.header.workspace_id)?;
        write_u16_len_prefixed_str(&mut out, &self.header.resource_id)?;
        out.extend_from_slice(&self.header.updated_at.timestamp().to_be_bytes());
        out.extend_from_slice(
            &self
                .header
                .updated_at
                .timestamp_subsec_nanos()
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.header.ciphertext_bytes.to_be_bytes());

        out.extend_from_slice(&self.wrapped_dek.envelope_version.to_be_bytes());
        out.extend_from_slice(&self.wrapped_dek.key_version.to_be_bytes());
        out.extend_from_slice(&self.wrapped_dek.ephemeral_public_key);
        if self.header.kem_algorithm.is_hybrid() {
            let kem_ct = self.wrapped_dek.kem_ciphertext.as_deref().ok_or_else(|| {
                CryptoError::EnvelopeValidationFailed(
                    "hybrid SealedDraft is missing ML-KEM-768 ciphertext".to_owned(),
                )
            })?;
            out.extend_from_slice(kem_ct);
        }
        out.extend_from_slice(&self.wrapped_dek.nonce);
        out.extend_from_slice(&self.wrapped_dek.wrapped_key_ciphertext);

        let meta_len = u32::try_from(self.encrypted_metadata.len()).map_err(|_| {
            CryptoError::MalformedStream("encrypted_metadata length overflows u32".to_owned())
        })?;
        out.extend_from_slice(&meta_len.to_be_bytes());
        out.extend_from_slice(&self.encrypted_metadata);

        let body_len = u64::try_from(self.encrypted_body.len()).map_err(|_| {
            CryptoError::MalformedStream("encrypted_body length overflows u64".to_owned())
        })?;
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&self.encrypted_body);

        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }

    /// Parses and strictly validates a `.vdraft` binary payload, enforcing size caps, checked
    /// integer arithmetic, exact length matching, and trailing-byte rejection.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_SEALED_DRAFT_WIRE_BYTES {
            return Err(CryptoError::MalformedStream(format!(
                "SealedDraft wire length ({}) exceeds maximum ({MAX_SEALED_DRAFT_WIRE_BYTES})",
                bytes.len()
            )));
        }

        let mut cursor = bytes;
        let header = parse_header_from_cursor(&mut cursor)?;

        let envelope_version = read_u16_be(&mut cursor)?;
        if envelope_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported wrapped DEK envelope version v{envelope_version}"
            )));
        }
        let key_version = read_u32_be(&mut cursor)?;
        if key_version != DRAFT_ENVELOPE_KEY_VERSION {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "unexpected SealedDraft wrapped DEK key_version {key_version}"
            )));
        }

        let ephemeral_public_key = read_exact_slice(&mut cursor, X25519_PUBLIC_KEY_LEN)?.to_vec();
        let kem_ciphertext = if header.kem_algorithm.is_hybrid() {
            Some(read_exact_slice(&mut cursor, ML_KEM_768_CIPHERTEXT_LEN)?.to_vec())
        } else {
            None
        };
        let nonce = read_exact_slice(&mut cursor, NONCE_LEN)?.to_vec();
        let wrapped_key_ciphertext =
            read_exact_slice(&mut cursor, WRAPPED_DEK_CIPHERTEXT_LEN)?.to_vec();

        let meta_len_u32 = read_u32_be(&mut cursor)?;
        let meta_len = usize::try_from(meta_len_u32).map_err(|_| {
            CryptoError::MalformedStream("encrypted_metadata length overflows usize".to_owned())
        })?;
        if meta_len == 0 || meta_len > MAX_ENCRYPTED_DRAFT_METADATA_LEN {
            return Err(CryptoError::MalformedStream(format!(
                "encrypted_metadata length ({meta_len}) out of allowed range 1..={MAX_ENCRYPTED_DRAFT_METADATA_LEN}"
            )));
        }
        let encrypted_metadata = read_exact_slice(&mut cursor, meta_len)?.to_vec();

        let body_len_u64 = read_u64_be(&mut cursor)?;
        let body_len = usize::try_from(body_len_u64).map_err(|_| {
            CryptoError::MalformedStream("encrypted_body length overflows usize".to_owned())
        })?;
        if body_len == 0 || body_len > MAX_ENCRYPTED_DRAFT_BODY_LEN {
            return Err(CryptoError::MalformedStream(format!(
                "encrypted_body length ({body_len}) out of allowed range 1..={MAX_ENCRYPTED_DRAFT_BODY_LEN}"
            )));
        }
        let encrypted_body = read_exact_slice(&mut cursor, body_len)?.to_vec();

        if !cursor.is_empty() {
            return Err(CryptoError::MalformedStream(format!(
                "unexpected trailing {} byte(s) after SealedDraft payload",
                cursor.len()
            )));
        }

        let expected_ct_bytes = u64::from(meta_len_u32)
            .checked_add(body_len_u64)
            .ok_or_else(|| {
                CryptoError::MalformedStream(
                    "SealedDraft ciphertext_bytes arithmetic overflow".to_owned(),
                )
            })?;
        if header.ciphertext_bytes != expected_ct_bytes {
            return Err(CryptoError::MalformedStream(
                "SealedDraft header ciphertext_bytes does not match payload sizes".to_owned(),
            ));
        }

        let wrapped_dek = WrappedKeyEnvelope {
            envelope_version,
            algorithm: header.kem_algorithm,
            scope: EnvelopeScope::File,
            key_version,
            ephemeral_public_key,
            kem_ciphertext,
            nonce,
            wrapped_key_ciphertext,
        };

        Ok(Self {
            header,
            wrapped_dek,
            encrypted_metadata,
            encrypted_body,
        })
    }

    /// Parses and validates ONLY the strictly opaque outer [`DraftHeader`] from a `.vdraft`
    /// byte slice without allocating or reading the encrypted body.
    pub fn inspect_header(bytes: &[u8]) -> Result<DraftHeader, CryptoError> {
        let mut cursor = bytes;
        parse_header_from_cursor(&mut cursor)
    }

    /// Parses and validates ONLY the strictly opaque outer [`DraftHeader`] directly from a
    /// streaming reader, reading at most [`MAX_DRAFT_HEADER_WIRE_BYTES`] (677) bytes.
    pub fn read_header_from_reader<R: Read>(reader: &mut R) -> Result<DraftHeader, CryptoError> {
        let mut prefix = [0u8; 7];
        read_exact_or_truncated(reader, &mut prefix)?;
        if prefix[..4] != VEIL_DRAFT_MAGIC {
            return Err(CryptoError::MalformedStream(
                "invalid SealedDraft magic bytes".to_owned(),
            ));
        }
        let format_version = u16::from_be_bytes([prefix[4], prefix[5]]);
        if format_version != SEALED_DRAFT_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported SealedDraft format version v{format_version}"
            )));
        }
        let kem_algorithm = KeyWrapAlgorithm::from_id(prefix[6]).ok_or_else(|| {
            CryptoError::UnsupportedFormat(format!(
                "unsupported SealedDraft KEM algorithm id {}",
                prefix[6]
            ))
        })?;

        let draft_id = read_opaque_id_from_reader(reader, "draft_id")?;
        let user_id = read_opaque_id_from_reader(reader, "user_id")?;
        let device_id = read_opaque_id_from_reader(reader, "device_id")?;
        let workspace_id = read_opaque_id_from_reader(reader, "workspace_id")?;
        let resource_id = read_opaque_id_from_reader(reader, "resource_id")?;

        let mut tail = [0u8; 20];
        read_exact_or_truncated(reader, &mut tail)?;
        let secs = i64::from_be_bytes([
            tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
        ]);
        let nanos = u32::from_be_bytes([tail[8], tail[9], tail[10], tail[11]]);
        let updated_at = DateTime::from_timestamp(secs, nanos).ok_or_else(|| {
            CryptoError::InvalidMetadata(format!(
                "out-of-range SealedDraft UTC timestamp ({secs}s, {nanos}ns)"
            ))
        })?;
        let ciphertext_bytes = u64::from_be_bytes([
            tail[12], tail[13], tail[14], tail[15], tail[16], tail[17], tail[18], tail[19],
        ]);

        let header = DraftHeader {
            format_version,
            draft_id,
            user_id,
            device_id,
            workspace_id,
            resource_id,
            updated_at,
            ciphertext_bytes,
            kem_algorithm,
        };
        header.validate()?;
        Ok(header)
    }

    fn validate_wire_components(&self) -> Result<(), CryptoError> {
        if self.wrapped_dek.envelope_version != KEY_ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedFormat(format!(
                "unsupported wrapped DEK envelope version v{}",
                self.wrapped_dek.envelope_version
            )));
        }
        if self.wrapped_dek.algorithm != self.header.kem_algorithm {
            return Err(CryptoError::EnvelopeValidationFailed(
                "wrapped DEK algorithm does not match outer DraftHeader".to_owned(),
            ));
        }
        if self.wrapped_dek.scope != EnvelopeScope::File
            || self.wrapped_dek.key_version != DRAFT_ENVELOPE_KEY_VERSION
        {
            return Err(CryptoError::EnvelopeValidationFailed(
                "wrapped DEK scope or key_version is invalid for SealedDraft".to_owned(),
            ));
        }
        if self.wrapped_dek.ephemeral_public_key.len() != X25519_PUBLIC_KEY_LEN {
            return Err(CryptoError::EnvelopeValidationFailed(
                "wrapped DEK ephemeral_public_key must be 32 bytes".to_owned(),
            ));
        }
        if self.header.kem_algorithm.is_hybrid() {
            match self.wrapped_dek.kem_ciphertext.as_deref() {
                Some(ct) if ct.len() == ML_KEM_768_CIPHERTEXT_LEN => {}
                _ => {
                    return Err(CryptoError::EnvelopeValidationFailed(
                        "hybrid wrapped DEK must carry a 1,088-byte ML-KEM-768 ciphertext"
                            .to_owned(),
                    ));
                }
            }
        } else if self.wrapped_dek.kem_ciphertext.is_some() {
            return Err(CryptoError::EnvelopeValidationFailed(
                "classical wrapped DEK must not carry ML-KEM-768 ciphertext".to_owned(),
            ));
        }
        if self.wrapped_dek.nonce.len() != NONCE_LEN {
            return Err(CryptoError::InvalidNonceLength {
                expected: NONCE_LEN,
                actual: self.wrapped_dek.nonce.len(),
            });
        }
        if self.wrapped_dek.wrapped_key_ciphertext.len() != WRAPPED_DEK_CIPHERTEXT_LEN {
            return Err(CryptoError::EnvelopeValidationFailed(
                "wrapped DEK ciphertext must be 48 bytes".to_owned(),
            ));
        }
        if self.encrypted_metadata.is_empty()
            || self.encrypted_metadata.len() > MAX_ENCRYPTED_DRAFT_METADATA_LEN
        {
            return Err(CryptoError::MalformedStream(
                "encrypted_metadata length is out of bounds".to_owned(),
            ));
        }
        if self.encrypted_body.is_empty()
            || self.encrypted_body.len() > MAX_ENCRYPTED_DRAFT_BODY_LEN
        {
            return Err(CryptoError::MalformedStream(
                "encrypted_body length is out of bounds".to_owned(),
            ));
        }
        let expected_ct = u64::try_from(self.encrypted_metadata.len())
            .ok()
            .and_then(|m| {
                u64::try_from(self.encrypted_body.len())
                    .ok()
                    .and_then(|b| m.checked_add(b))
            })
            .ok_or_else(|| {
                CryptoError::MalformedStream("ciphertext_bytes arithmetic overflow".to_owned())
            })?;
        if self.header.ciphertext_bytes != expected_ct {
            return Err(CryptoError::MalformedStream(
                "header ciphertext_bytes does not match encrypted payload lengths".to_owned(),
            ));
        }
        Ok(())
    }

    fn encoded_wire_len(&self) -> Result<usize, CryptoError> {
        let mut total = 4usize + 2 + 1;
        for id in [
            &self.header.draft_id,
            &self.header.user_id,
            &self.header.device_id,
            &self.header.workspace_id,
            &self.header.resource_id,
        ] {
            total = total
                .checked_add(2)
                .and_then(|n| n.checked_add(id.len()))
                .ok_or_else(|| {
                    CryptoError::MalformedStream("SealedDraft header length overflow".to_owned())
                })?;
        }
        // updated_at (12) + ciphertext_bytes (8) + wrap_ver (2) + wrap_key_ver (4)
        // + eph_pk (32) + optional kem_ct (1088) + nonce (12) + wrapped_dek (48)
        // + meta_len (4) + meta + body_len (8) + body
        let kem_len = if self.header.kem_algorithm.is_hybrid() {
            ML_KEM_768_CIPHERTEXT_LEN
        } else {
            0
        };
        let fixed_tail = 12usize
            + 8
            + 2
            + 4
            + X25519_PUBLIC_KEY_LEN
            + kem_len
            + NONCE_LEN
            + WRAPPED_DEK_CIPHERTEXT_LEN
            + 4
            + 8;
        total
            .checked_add(fixed_tail)
            .and_then(|n| n.checked_add(self.encrypted_metadata.len()))
            .and_then(|n| n.checked_add(self.encrypted_body.len()))
            .ok_or_else(|| {
                CryptoError::MalformedStream("SealedDraft total wire length overflow".to_owned())
            })
    }
}

const fn expected_cipher_suite_for_kem(algorithm: KeyWrapAlgorithm) -> CipherSuite {
    match algorithm {
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm => CipherSuite::Aes256Gcm,
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305 => {
            CipherSuite::ChaCha20Poly1305
        }
    }
}

/// Runs `SHA-256(bytes)` inside a dedicated non-inlined callee frame so its `BlockBuffer`
/// stack allocation is immediately overwritten by [`scrub_stack_frame`] at the same depth.
#[inline(never)]
fn sha256_inner(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Computes `SHA-256(bytes)` via [`sha256_inner`] and immediately scrubs the reclaimed stack
/// frame so partial plaintext blocks inside the `Sha256` state never linger on the stack.
#[inline(never)]
fn sha256_and_scrub(bytes: &[u8]) -> [u8; 32] {
    let digest = sha256_inner(bytes);
    scrub_stack_frame();
    digest
}

fn validate_opaque_id(field_name: &str, value: &str) -> Result<(), CryptoError> {
    if value.is_empty() || value.len() > MAX_DRAFT_OPAQUE_ID_LEN {
        return Err(CryptoError::InvalidMetadata(format!(
            "{field_name} length ({}) must be within 1..={MAX_DRAFT_OPAQUE_ID_LEN}",
            value.len()
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CryptoError::InvalidMetadata(format!(
            "{field_name} must contain only ASCII [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}

fn validate_original_filename(filename: &str) -> Result<(), CryptoError> {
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
    if contains_forbidden_control_or_bidi(filename) {
        return Err(CryptoError::InvalidMetadata(
            "original_filename must not contain control or Unicode Bidi override characters"
                .to_owned(),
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
    if contains_forbidden_control_or_bidi(path) {
        return Err(CryptoError::InvalidMetadata(
            "virtual_path must not contain control or Unicode Bidi override characters".to_owned(),
        ));
    }
    let mut segment_count = 0usize;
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

fn validate_plaintext_matches_metadata<'a>(
    plaintext: &'a SecretBuffer,
    metadata: &DraftMetadata,
) -> Result<&'a [u8], CryptoError> {
    let plaintext_slice = plaintext.try_as_slice()?;
    if plaintext_slice.len() > MAX_DRAFT_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidMetadata(format!(
            "draft plaintext length ({}) exceeds maximum ({MAX_DRAFT_PLAINTEXT_BYTES})",
            plaintext_slice.len()
        )));
    }
    let actual_len = u64::try_from(plaintext_slice.len()).map_err(|_| {
        CryptoError::InvalidMetadata("draft plaintext length overflows u64".to_owned())
    })?;
    if actual_len != metadata.plaintext_bytes {
        return Err(CryptoError::InvalidMetadata(
            "DraftMetadata plaintext_bytes does not match plaintext buffer length".to_owned(),
        ));
    }
    let computed_digest = sha256_and_scrub(plaintext_slice);
    if !bool::from(computed_digest.ct_eq(&metadata.plaintext_sha256)) {
        return Err(CryptoError::InvalidMetadata(
            "DraftMetadata plaintext_sha256 does not match plaintext buffer digest".to_owned(),
        ));
    }
    Ok(plaintext_slice)
}

fn verify_opened_plaintext_digest(
    plaintext: &ZeroizingPlaintext,
    metadata: &DraftMetadata,
) -> Result<(), CryptoError> {
    if plaintext.len() > MAX_DRAFT_PLAINTEXT_BYTES {
        return Err(CryptoError::MalformedStream(format!(
            "decrypted draft plaintext ({}) exceeds maximum ({MAX_DRAFT_PLAINTEXT_BYTES})",
            plaintext.len()
        )));
    }
    let actual_len = u64::try_from(plaintext.len()).map_err(|_| {
        CryptoError::MalformedStream("decrypted draft plaintext length overflows u64".to_owned())
    })?;
    if actual_len != metadata.plaintext_bytes {
        return Err(CryptoError::AuthenticationFailed);
    }
    let computed_digest = sha256_and_scrub(plaintext.as_slice());
    if !bool::from(computed_digest.ct_eq(&metadata.plaintext_sha256)) {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(())
}

fn checked_ciphertext_total(meta_len: usize, body_len: usize) -> Result<u64, CryptoError> {
    let meta_len_u64 = u64::try_from(meta_len).map_err(|_| {
        CryptoError::MalformedStream("encrypted_metadata length overflows u64".to_owned())
    })?;
    let body_len_u64 = u64::try_from(body_len).map_err(|_| {
        CryptoError::MalformedStream("encrypted_body length overflows u64".to_owned())
    })?;
    meta_len_u64.checked_add(body_len_u64).ok_or_else(|| {
        CryptoError::MalformedStream("draft ciphertext_bytes arithmetic overflow".to_owned())
    })
}

fn append_canonical_scope_aad(
    out: &mut Vec<u8>,
    format_version: u16,
    purpose: u8,
    fields: [&str; 5],
) -> Result<(), CryptoError> {
    out.extend_from_slice(DRAFT_AAD_DOMAIN);
    out.extend_from_slice(&format_version.to_be_bytes());
    out.push(purpose);
    for field in fields {
        let len = u32::try_from(field.len()).map_err(|_| {
            CryptoError::InvalidMetadata("draft AAD field length overflows u32".to_owned())
        })?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    Ok(())
}

fn build_dek_wrap_aad(header: &DraftHeader) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(192);
    append_canonical_scope_aad(
        &mut out,
        header.format_version,
        DRAFT_AAD_PURPOSE_WRAP_DEK,
        [
            &header.draft_id,
            &header.user_id,
            &header.device_id,
            &header.workspace_id,
            &header.resource_id,
        ],
    )?;
    out.extend_from_slice(&header.updated_at.timestamp().to_be_bytes());
    out.extend_from_slice(&header.updated_at.timestamp_subsec_nanos().to_be_bytes());
    out.extend_from_slice(&header.ciphertext_bytes.to_be_bytes());
    out.push(header.kem_algorithm.id());
    Ok(out)
}

fn build_metadata_aad(format_version: u16, scope: &DraftScope) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(160);
    append_canonical_scope_aad(
        &mut out,
        format_version,
        DRAFT_AAD_PURPOSE_METADATA,
        [
            &scope.draft_id,
            &scope.user_id,
            &scope.device_id,
            &scope.workspace_id,
            &scope.resource_id,
        ],
    )?;
    Ok(out)
}

fn build_body_aad(
    format_version: u16,
    scope: &DraftScope,
    encrypted_metadata_sha256: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(192);
    append_canonical_scope_aad(
        &mut out,
        format_version,
        DRAFT_AAD_PURPOSE_BODY,
        [
            &scope.draft_id,
            &scope.user_id,
            &scope.device_id,
            &scope.workspace_id,
            &scope.resource_id,
        ],
    )?;
    out.extend_from_slice(encrypted_metadata_sha256);
    Ok(out)
}

fn encoded_draft_metadata_binary_len(metadata: &DraftMetadata) -> Result<usize, CryptoError> {
    // inner_ver(1) + len+virtual_path + len+original_filename + editor_kind(1)
    // + base_blob_id_flag(1) + optional(len+base_blob_id)
    // + base_blob_version(8) + base_key_version(4) + saved_at(12) + sha256(32) + plaintext_bytes(8)
    let mut len = 1usize;
    for s in [&metadata.virtual_path, &metadata.original_filename] {
        len = len
            .checked_add(4)
            .and_then(|n| n.checked_add(s.len()))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata("DraftMetadata binary length overflow".to_owned())
            })?;
    }
    len = len
        .checked_add(1 + 1)
        .ok_or_else(|| CryptoError::InvalidMetadata("DraftMetadata length overflow".to_owned()))?;
    if let Some(ref blob_id) = metadata.base_blob_id {
        len = len
            .checked_add(4)
            .and_then(|n| n.checked_add(blob_id.len()))
            .ok_or_else(|| {
                CryptoError::InvalidMetadata(
                    "DraftMetadata base_blob_id length overflow".to_owned(),
                )
            })?;
    }
    len.checked_add(8 + 4 + 12 + 32 + 8)
        .ok_or_else(|| CryptoError::InvalidMetadata("DraftMetadata length overflow".to_owned()))
}

fn write_slice_bytes(dst: &mut [u8], offset: &mut usize, src: &[u8]) -> Result<(), CryptoError> {
    let end = offset
        .checked_add(src.len())
        .ok_or_else(|| CryptoError::InvalidMetadata("metadata slice offset overflow".to_owned()))?;
    let target = dst.get_mut(*offset..end).ok_or_else(|| {
        CryptoError::InvalidMetadata("metadata slice write out of bounds".to_owned())
    })?;
    target.copy_from_slice(src);
    *offset = end;
    Ok(())
}

fn write_u32_len_prefixed_str_to_slice(
    dst: &mut [u8],
    offset: &mut usize,
    value: &str,
) -> Result<(), CryptoError> {
    let len = u32::try_from(value.len()).map_err(|_| {
        CryptoError::InvalidMetadata("metadata string length overflows u32".to_owned())
    })?;
    write_slice_bytes(dst, offset, &len.to_be_bytes())?;
    write_slice_bytes(dst, offset, value.as_bytes())
}

fn serialize_and_pad_draft_metadata(
    metadata: &DraftMetadata,
    policy: MemoryLockPolicy,
) -> Result<ZeroizingPlaintext, CryptoError> {
    let raw_len = encoded_draft_metadata_binary_len(metadata)?;
    let payload_len_u32 = u32::try_from(raw_len).map_err(|_| {
        CryptoError::InvalidMetadata("serialized DraftMetadata exceeds u32".to_owned())
    })?;

    let unpadded_len = 4usize.checked_add(raw_len).ok_or_else(|| {
        CryptoError::InvalidMetadata("serialized DraftMetadata length overflow".to_owned())
    })?;
    let padded_len = unpadded_len
        .div_ceil(DRAFT_METADATA_PADDING_BLOCK)
        .checked_mul(DRAFT_METADATA_PADDING_BLOCK)
        .ok_or_else(|| {
            CryptoError::InvalidMetadata("padded DraftMetadata length overflow".to_owned())
        })?;
    if padded_len > MAX_ENCRYPTED_DRAFT_METADATA_LEN {
        return Err(CryptoError::InvalidMetadata(
            "padded DraftMetadata exceeds maximum encrypted metadata size".to_owned(),
        ));
    }

    // Encode directly into one page-isolated, zero-initialized SecretBuffer (zero Vec reallocs).
    let mut padded = SecretBuffer::zeroed(padded_len, policy)?;
    let dst = padded.as_mut_slice();
    let mut offset = 0usize;

    write_slice_bytes(dst, &mut offset, &payload_len_u32.to_be_bytes())?;
    write_slice_bytes(dst, &mut offset, &[INNER_DRAFT_METADATA_VERSION])?;
    write_u32_len_prefixed_str_to_slice(dst, &mut offset, &metadata.virtual_path)?;
    write_u32_len_prefixed_str_to_slice(dst, &mut offset, &metadata.original_filename)?;
    write_slice_bytes(dst, &mut offset, &[metadata.editor_kind.id()])?;

    match metadata.base_blob_id.as_deref() {
        None => write_slice_bytes(dst, &mut offset, &[0])?,
        Some(blob_id) => {
            write_slice_bytes(dst, &mut offset, &[1])?;
            write_u32_len_prefixed_str_to_slice(dst, &mut offset, blob_id)?;
        }
    }

    write_slice_bytes(dst, &mut offset, &metadata.base_blob_version.to_be_bytes())?;
    write_slice_bytes(dst, &mut offset, &metadata.base_key_version.to_be_bytes())?;
    write_slice_bytes(
        dst,
        &mut offset,
        &metadata.saved_at.timestamp().to_be_bytes(),
    )?;
    write_slice_bytes(
        dst,
        &mut offset,
        &metadata.saved_at.timestamp_subsec_nanos().to_be_bytes(),
    )?;
    write_slice_bytes(dst, &mut offset, &metadata.plaintext_sha256)?;
    write_slice_bytes(dst, &mut offset, &metadata.plaintext_bytes.to_be_bytes())?;

    debug_assert_eq!(offset, unpadded_len);
    Ok(padded)
}

#[allow(clippy::manual_is_multiple_of)]
fn unpad_from_block(padded: &[u8]) -> Result<&[u8], CryptoError> {
    if padded.len() < DRAFT_METADATA_PADDING_BLOCK
        || padded.len() % DRAFT_METADATA_PADDING_BLOCK != 0
    {
        return Err(CryptoError::MalformedStream(
            "decrypted DraftMetadata payload failed 256-byte block-alignment invariant".to_owned(),
        ));
    }
    let payload_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]);
    let payload_len_usize = usize::try_from(payload_len).map_err(|_| {
        CryptoError::MalformedStream("decrypted DraftMetadata length overflows usize".to_owned())
    })?;
    let end = 4usize
        .checked_add(payload_len_usize)
        .ok_or_else(|| CryptoError::MalformedStream("DraftMetadata length overflow".to_owned()))?;
    if end > padded.len() {
        return Err(CryptoError::MalformedStream(
            "decrypted DraftMetadata length prefix exceeds padded buffer".to_owned(),
        ));
    }

    let mut non_zero_acc = 0u8;
    for &byte in &padded[end..] {
        non_zero_acc |= byte;
    }
    if non_zero_acc != 0 {
        return Err(CryptoError::MalformedStream(
            "non-zero byte found in DraftMetadata block padding".to_owned(),
        ));
    }

    Ok(&padded[4..end])
}

fn unpad_and_decode_draft_metadata(padded: &[u8]) -> Result<DraftMetadata, CryptoError> {
    let mut cursor = unpad_from_block(padded)?;
    let ver = read_exact_slice(&mut cursor, 1)?[0];
    if ver != INNER_DRAFT_METADATA_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported inner DraftMetadata encoding v{ver}"
        )));
    }

    // Populate directly inside DraftMetadata so Drop scrubs any already-decoded strings
    // if a subsequent field or validation check returns Err.
    let mut metadata = DraftMetadata {
        virtual_path: String::new(),
        original_filename: String::new(),
        editor_kind: DraftEditorKind::Basic,
        base_blob_id: None,
        base_blob_version: 0,
        base_key_version: 0,
        saved_at: DateTime::UNIX_EPOCH,
        plaintext_sha256: [0u8; 32],
        plaintext_bytes: 0,
    };

    metadata.virtual_path = read_u32_len_prefixed_string(&mut cursor, MAX_VIRTUAL_PATH_BYTES)?;
    metadata.original_filename =
        read_u32_len_prefixed_string(&mut cursor, MAX_ORIGINAL_FILENAME_BYTES)?;

    let editor_id = read_exact_slice(&mut cursor, 1)?[0];
    metadata.editor_kind = DraftEditorKind::from_id(editor_id).ok_or_else(|| {
        CryptoError::UnsupportedFormat(format!("unsupported DraftEditorKind id {editor_id}"))
    })?;

    metadata.base_blob_id = match read_exact_slice(&mut cursor, 1)?[0] {
        0 => None,
        1 => Some(read_u32_len_prefixed_string(
            &mut cursor,
            MAX_DRAFT_OPAQUE_ID_LEN,
        )?),
        flag => {
            return Err(CryptoError::MalformedStream(format!(
                "invalid DraftMetadata base_blob_id presence flag 0x{flag:02x}"
            )));
        }
    };

    metadata.base_blob_version = read_u64_be(&mut cursor)?;
    metadata.base_key_version = read_u32_be(&mut cursor)?;
    metadata.saved_at = read_timestamp_utc(&mut cursor)?;
    let sha_slice = read_exact_slice(&mut cursor, 32)?;
    metadata.plaintext_sha256.copy_from_slice(sha_slice);
    metadata.plaintext_bytes = read_u64_be(&mut cursor)?;

    if !cursor.is_empty() {
        return Err(CryptoError::MalformedStream(
            "unexpected trailing bytes inside binary DraftMetadata".to_owned(),
        ));
    }

    metadata.validate()?;
    Ok(metadata)
}

fn parse_header_from_cursor(cursor: &mut &[u8]) -> Result<DraftHeader, CryptoError> {
    let magic = read_exact_slice(cursor, 4)?;
    if magic != VEIL_DRAFT_MAGIC {
        return Err(CryptoError::MalformedStream(
            "invalid SealedDraft magic bytes".to_owned(),
        ));
    }
    let format_version = read_u16_be(cursor)?;
    if format_version != SEALED_DRAFT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported SealedDraft format version v{format_version}"
        )));
    }
    let kem_id = read_exact_slice(cursor, 1)?[0];
    let kem_algorithm = KeyWrapAlgorithm::from_id(kem_id).ok_or_else(|| {
        CryptoError::UnsupportedFormat(format!("unsupported SealedDraft KEM algorithm id {kem_id}"))
    })?;

    let draft_id = read_u16_opaque_id(cursor, "draft_id")?;
    let user_id = read_u16_opaque_id(cursor, "user_id")?;
    let device_id = read_u16_opaque_id(cursor, "device_id")?;
    let workspace_id = read_u16_opaque_id(cursor, "workspace_id")?;
    let resource_id = read_u16_opaque_id(cursor, "resource_id")?;
    let updated_at = read_timestamp_utc(cursor)?;
    let ciphertext_bytes = read_u64_be(cursor)?;

    let header = DraftHeader {
        format_version,
        draft_id,
        user_id,
        device_id,
        workspace_id,
        resource_id,
        updated_at,
        ciphertext_bytes,
        kem_algorithm,
    };
    header.validate()?;
    Ok(header)
}

fn write_u16_len_prefixed_str(out: &mut Vec<u8>, value: &str) -> Result<(), CryptoError> {
    let len = u16::try_from(value.len()).map_err(|_| {
        CryptoError::InvalidMetadata("opaque identifier length overflows u16".to_owned())
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn read_exact_slice<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], CryptoError> {
    if cursor.len() < len {
        return Err(CryptoError::TruncatedStream);
    }
    let (head, rest) = cursor.split_at(len);
    *cursor = rest;
    Ok(head)
}

fn read_u16_be(cursor: &mut &[u8]) -> Result<u16, CryptoError> {
    let bytes = read_exact_slice(cursor, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32_be(cursor: &mut &[u8]) -> Result<u32, CryptoError> {
    let bytes = read_exact_slice(cursor, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_be(cursor: &mut &[u8]) -> Result<u64, CryptoError> {
    let bytes = read_exact_slice(cursor, 8)?;
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_i64_be(cursor: &mut &[u8]) -> Result<i64, CryptoError> {
    let bytes = read_exact_slice(cursor, 8)?;
    Ok(i64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_timestamp_utc(cursor: &mut &[u8]) -> Result<DateTime<Utc>, CryptoError> {
    let secs = read_i64_be(cursor)?;
    let nanos = read_u32_be(cursor)?;
    DateTime::from_timestamp(secs, nanos).ok_or_else(|| {
        CryptoError::InvalidMetadata(format!(
            "out-of-range DraftMetadata UTC timestamp ({secs}s, {nanos}ns)"
        ))
    })
}

fn read_u16_opaque_id(cursor: &mut &[u8], field_name: &str) -> Result<String, CryptoError> {
    let len = usize::from(read_u16_be(cursor)?);
    if len == 0 || len > MAX_DRAFT_OPAQUE_ID_LEN {
        return Err(CryptoError::InvalidMetadata(format!(
            "{field_name} length ({len}) must be within 1..={MAX_DRAFT_OPAQUE_ID_LEN}"
        )));
    }
    let raw = read_exact_slice(cursor, len)?;
    let s = core::str::from_utf8(raw).map_err(|err| {
        CryptoError::InvalidMetadata(format!("invalid UTF-8 in {field_name}: {err}"))
    })?;
    validate_opaque_id(field_name, s)?;
    Ok(s.to_owned())
}

fn read_u32_len_prefixed_string(cursor: &mut &[u8], max_len: usize) -> Result<String, CryptoError> {
    let len_u32 = read_u32_be(cursor)?;
    let len = usize::try_from(len_u32).map_err(|_| {
        CryptoError::MalformedStream("DraftMetadata string length overflows usize".to_owned())
    })?;
    if len > max_len {
        return Err(CryptoError::InvalidMetadata(format!(
            "DraftMetadata string length ({len}) exceeds maximum ({max_len})"
        )));
    }
    let raw = read_exact_slice(cursor, len)?;
    let s = core::str::from_utf8(raw).map_err(|err| {
        CryptoError::InvalidMetadata(format!("invalid UTF-8 in DraftMetadata: {err}"))
    })?;
    Ok(s.to_owned())
}

fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), CryptoError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(CryptoError::TruncatedStream)
        }
        Err(err) => Err(CryptoError::from(err)),
    }
}

fn read_opaque_id_from_reader<R: Read>(
    reader: &mut R,
    field_name: &str,
) -> Result<String, CryptoError> {
    let mut len_buf = [0u8; 2];
    read_exact_or_truncated(reader, &mut len_buf)?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len == 0 || len > MAX_DRAFT_OPAQUE_ID_LEN {
        return Err(CryptoError::InvalidMetadata(format!(
            "{field_name} length ({len}) must be within 1..={MAX_DRAFT_OPAQUE_ID_LEN}"
        )));
    }
    let mut id_buf = [0u8; MAX_DRAFT_OPAQUE_ID_LEN];
    read_exact_or_truncated(reader, &mut id_buf[..len])?;
    let s = core::str::from_utf8(&id_buf[..len]).map_err(|err| {
        CryptoError::InvalidMetadata(format!("invalid UTF-8 in {field_name}: {err}"))
    })?;
    validate_opaque_id(field_name, s)?;
    Ok(s.to_owned())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chrono::{TimeZone as _, Utc};

    use super::*;
    use crate::envelope::{ClientKeyPair, FileKeyEnvelope};
    use crate::metadata::{DocumentMetadata, OpaqueBlobName, SealedBlob, WorkspaceId};

    fn sample_scope() -> DraftScope {
        DraftScope::new(
            "usr_alice_01",
            "dev_laptop_01",
            "ws_finance_01",
            "res_doc_01",
        )
        .unwrap()
    }

    fn sample_plaintext(bytes: &[u8]) -> SecretBuffer {
        SecretBuffer::with_policy(bytes, BULK_PAYLOAD_LOCK_POLICY).unwrap()
    }

    fn sample_metadata(plaintext: &SecretBuffer, base_blob_id: Option<String>) -> DraftMetadata {
        let saved_at = Utc.with_ymd_and_hms(2026, 12, 12, 18, 30, 0).unwrap();
        DraftMetadata::for_plaintext(
            "/Finance/Q4/Board-Deck-Secret.docx",
            "Board-Deck-Secret.docx",
            DraftEditorKind::RichOffice,
            base_blob_id,
            7,
            3,
            saved_at,
            plaintext,
        )
        .unwrap()
    }

    #[test]
    fn deterministic_opaque_draft_id_is_domain_separated_and_collision_resistant() {
        let id1 = derive_opaque_draft_id("u1", "d1", "w1", "r1").unwrap();
        let id2 = derive_opaque_draft_id("u1", "d1", "w1", "r1").unwrap();
        assert_eq!(id1, id2);
        assert!(is_valid_opaque_draft_id(&id1));
        assert!(id1.starts_with(OPAQUE_DRAFT_ID_PREFIX));
        assert_eq!(id1.len(), 68);

        // Length-prefixing prevents concatenation ambiguity (`"u1"+"d12"` != `"u1d"+"12"`).
        let a = derive_opaque_draft_id("u1", "d12", "w1", "r1").unwrap();
        let b = derive_opaque_draft_id("u1d", "12", "w1", "r1").unwrap();
        assert_ne!(a, b);

        // Rejects invalid characters and uppercase hex in validator.
        assert!(!is_valid_opaque_draft_id("drf_short"));
        assert!(!is_valid_opaque_draft_id(&id1.to_uppercase()));
        assert!(!is_valid_opaque_draft_id("../etc/passwd"));
        assert!(derive_opaque_draft_id("../bad", "d1", "w1", "r1").is_err());
        assert!(derive_opaque_draft_id("", "d1", "w1", "r1").is_err());
    }

    #[test]
    fn hybrid_pq_round_trip_empty_small_and_multichunk_both_cipher_suites() {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let now = Utc.with_ymd_and_hms(2026, 12, 12, 19, 0, 0).unwrap();

        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"small secret draft text".to_vec(),
            vec![0xAB; 160 * 1024 + 37],
        ];

        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            for (idx, raw) in payloads.iter().enumerate() {
                let pt = sample_plaintext(raw);
                let base_blob = if idx == 0 {
                    None
                } else {
                    Some("blob_0123456789abcdef".to_owned())
                };
                let meta = sample_metadata(&pt, base_blob);
                let sealed = SealedDraft::seal(
                    &scope,
                    &meta,
                    &pt,
                    DraftRecipientPublicKey::Hybrid(kp.public_key()),
                    suite,
                    now,
                    MemoryLockPolicy::BestEffort,
                    &registry,
                )
                .unwrap();

                assert_eq!(
                    sealed.header().kem_algorithm,
                    KeyWrapAlgorithm::hybrid_for_cipher_suite(suite)
                );
                assert!(sealed.header().kem_algorithm.is_hybrid());

                let wire = sealed.to_bytes().unwrap();
                let inspected = SealedDraft::inspect_header(&wire).unwrap();
                assert_eq!(&inspected, sealed.header());

                let mut reader = Cursor::new(&wire);
                let streamed_header = SealedDraft::read_header_from_reader(&mut reader).unwrap();
                assert_eq!(&streamed_header, sealed.header());

                let decoded = SealedDraft::from_bytes(&wire).unwrap();
                assert_eq!(decoded, sealed);

                let opened = decoded
                    .open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry)
                    .unwrap();
                assert_eq!(opened.header, *sealed.header());
                assert_eq!(opened.metadata, meta);
                assert_eq!(opened.plaintext.as_slice(), raw.as_slice());
            }
        }
    }

    #[test]
    fn classical_legacy_v1_round_trip_and_anti_downgrade_enforcement() {
        let classical_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let hybrid_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let now = Utc::now();
        let pt = sample_plaintext(b"legacy v1 draft content");
        let meta = sample_metadata(&pt, None);

        // Classical round-trip works with ClassicalLegacyV1 keypair.
        let classical_draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::ClassicalLegacyV1(classical_kp.public_key()),
            CipherSuite::Aes256Gcm,
            now,
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();
        assert!(!classical_draft.header().kem_algorithm.is_hybrid());
        let wire = classical_draft.to_bytes().unwrap();
        let decoded = SealedDraft::from_bytes(&wire).unwrap();
        let opened = decoded
            .open(
                &scope,
                DraftDeviceKeyPair::ClassicalLegacyV1(classical_kp.secret_key()),
                &registry,
            )
            .unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"legacy v1 draft content");

        // Anti-downgrade: Hybrid device keypair MUST refuse a classical draft (even if wrapped to its X25519 key!).
        let downgraded_to_hybrid_x25519 = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::ClassicalLegacyV1(&hybrid_kp.public_key().x25519),
            CipherSuite::Aes256Gcm,
            now,
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();
        let downgrade_err = downgraded_to_hybrid_x25519
            .open(&scope, DraftDeviceKeyPair::Hybrid(&hybrid_kp), &registry)
            .unwrap_err();
        assert!(matches!(
            downgrade_err,
            CryptoError::EnvelopeValidationFailed(_)
        ));

        // Classical device keypair MUST refuse a hybrid draft.
        let hybrid_draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(hybrid_kp.public_key()),
            CipherSuite::ChaCha20Poly1305,
            now,
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();
        let classical_err = hybrid_draft
            .open(
                &scope,
                DraftDeviceKeyPair::ClassicalLegacyV1(classical_kp.secret_key()),
                &registry,
            )
            .unwrap_err();
        assert!(matches!(
            classical_err,
            CryptoError::EnvelopeValidationFailed(_)
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn scope_transplant_wrong_key_and_outer_header_tamper_rejected() {
        let kp_a = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let kp_b = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let now = Utc.with_ymd_and_hms(2026, 12, 12, 19, 0, 0).unwrap();
        let pt = sample_plaintext(b"bound to exact draft scope");
        let meta = sample_metadata(&pt, Some("blob_aaa".to_owned()));

        let sealed = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(kp_a.public_key()),
            CipherSuite::Aes256Gcm,
            now,
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();

        // Wrong device keypair rejected.
        let wrong_key_err = sealed
            .open(&scope, DraftDeviceKeyPair::Hybrid(&kp_b), &registry)
            .unwrap_err();
        assert_eq!(wrong_key_err, CryptoError::AuthenticationFailed);

        // Scope transplant (wrong draft_id, user_id, device_id, workspace_id, resource_id).
        let mutated_scopes = [
            DraftScope::with_draft_id(
                "drf_0000000000000000000000000000000000000000000000000000000000000000",
                &scope.user_id,
                &scope.device_id,
                &scope.workspace_id,
                &scope.resource_id,
            )
            .unwrap(),
            DraftScope::with_draft_id(
                &scope.draft_id,
                "usr_eve_99",
                &scope.device_id,
                &scope.workspace_id,
                &scope.resource_id,
            )
            .unwrap(),
            DraftScope::with_draft_id(
                &scope.draft_id,
                &scope.user_id,
                "dev_other_99",
                &scope.workspace_id,
                &scope.resource_id,
            )
            .unwrap(),
            DraftScope::with_draft_id(
                &scope.draft_id,
                &scope.user_id,
                &scope.device_id,
                "ws_other_99",
                &scope.resource_id,
            )
            .unwrap(),
            DraftScope::with_draft_id(
                &scope.draft_id,
                &scope.user_id,
                &scope.device_id,
                &scope.workspace_id,
                "res_other_99",
            )
            .unwrap(),
        ];
        for wrong_scope in &mutated_scopes {
            assert!(
                sealed
                    .open(wrong_scope, DraftDeviceKeyPair::Hybrid(&kp_a), &registry)
                    .is_err()
            );

            // Even if attacker rewrites outer header to match `wrong_scope`, AAD rejects it!
            let mut transplanted = sealed.clone();
            transplanted
                .header
                .draft_id
                .clone_from(&wrong_scope.draft_id);
            transplanted.header.user_id.clone_from(&wrong_scope.user_id);
            transplanted
                .header
                .device_id
                .clone_from(&wrong_scope.device_id);
            transplanted
                .header
                .workspace_id
                .clone_from(&wrong_scope.workspace_id);
            transplanted
                .header
                .resource_id
                .clone_from(&wrong_scope.resource_id);
            assert_eq!(
                transplanted
                    .open(wrong_scope, DraftDeviceKeyPair::Hybrid(&kp_a), &registry)
                    .unwrap_err(),
                CryptoError::AuthenticationFailed
            );
        }

        // Tampering with outer `updated_at` (e.g., to defeat TTL pruning) fails DEK wrap AAD!
        let mut tampered_ts = sealed.clone();
        tampered_ts.header.updated_at = now + chrono::Duration::days(365);
        assert_eq!(
            tampered_ts
                .open(&scope, DraftDeviceKeyPair::Hybrid(&kp_a), &registry)
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Tampering with encrypted_metadata or encrypted_body fails AEAD authentication.
        let mut tampered_meta = sealed.clone();
        let mlast = tampered_meta.encrypted_metadata.len() - 1;
        tampered_meta.encrypted_metadata[mlast] ^= 0x01;
        assert_eq!(
            tampered_meta
                .open(&scope, DraftDeviceKeyPair::Hybrid(&kp_a), &registry)
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        let mut tampered_body = sealed;
        let blast = tampered_body.encrypted_body.len() - 1;
        tampered_body.encrypted_body[blast] ^= 0x01;
        assert_eq!(
            tampered_body
                .open(&scope, DraftDeviceKeyPair::Hybrid(&kp_a), &registry)
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn cross_format_confusion_with_sealed_blob_and_file_key_envelope_rejected() {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let now = Utc::now();
        let pt = sample_plaintext(b"domain separation test");
        let meta = sample_metadata(&pt, None);

        let sealed_draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::Aes256Gcm,
            now,
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();

        // A SealedBlob's wire bytes (`VBLB`) cannot be parsed as a SealedDraft (`VDRF`).
        let key = PayloadKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
        let doc_meta = DocumentMetadata::new(
            "Report.docx",
            "/Report.docx",
            "application/octet-stream",
            1,
            now,
            now,
        )
        .unwrap();
        let ws_id = WorkspaceId::random();
        let blob = SealedBlob::seal_random(
            ws_id.clone(),
            &doc_meta,
            b"live workspace blob",
            CipherSuite::Aes256Gcm,
            &key,
            b"ws:ws_finance_01",
        )
        .unwrap();
        assert!(SealedDraft::from_bytes(&blob.bytes).is_err());
        assert!(SealedDraft::inspect_header(&blob.bytes).is_err());

        // SealedDraft wire bytes (`VDRF`) cannot be opened as a SealedBlob (`VBLB`).
        let draft_bytes = sealed_draft.to_bytes().unwrap();
        let fake_blob = SealedBlob {
            workspace_id: ws_id,
            blob_name: OpaqueBlobName::random(),
            bytes: draft_bytes,
        };
        assert!(fake_blob.open(&key, b"ws:ws_finance_01").is_err());

        // Transplanting a SealedDraft's wrapped DEK into FileKeyEnvelope fails authentication
        // because FileKeyEnvelope uses `veil-v1-file-key-envelope` AAD instead of `veil-v1-encrypted-draft\0`.
        let transplanted_fke = FileKeyEnvelope {
            format_version: KEY_ENVELOPE_VERSION,
            workspace_id: scope.workspace_id.clone(),
            resource_id: scope.resource_id.clone(),
            recipient_device_id: scope.device_id.clone(),
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            file_key_version: 1,
            wrapped_key: sealed_draft.wrapped_dek().clone(),
        };
        assert_eq!(
            transplanted_fke
                .unwrap_hybrid(
                    &kp,
                    &scope.workspace_id,
                    &scope.resource_id,
                    &scope.device_id,
                    MemoryLockPolicy::BestEffort,
                )
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn wire_decode_rejects_truncation_trailing_bytes_bad_version_and_overflows() {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let pt = sample_plaintext(b"wire bounds verification");
        let meta = sample_metadata(&pt, None);

        let draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::Aes256Gcm,
            Utc::now(),
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();
        let valid = draft.to_bytes().unwrap();

        // Trailing byte rejected.
        let mut with_trailing = valid.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            SealedDraft::from_bytes(&with_trailing),
            Err(CryptoError::MalformedStream(_))
        ));

        // Truncated at every prefix offset rejected cleanly without panicking.
        for cut in [0, 1, 3, 4, 6, 7, 20, 100, 1100, valid.len() - 1] {
            assert!(
                SealedDraft::from_bytes(&valid[..cut]).is_err(),
                "expected error for truncation at {cut}"
            );
        }

        // Bad magic rejected.
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            SealedDraft::from_bytes(&bad_magic),
            Err(CryptoError::MalformedStream(_))
        ));

        // Unsupported version rejected.
        let mut bad_ver = valid.clone();
        bad_ver[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            SealedDraft::from_bytes(&bad_ver),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        // Unknown KEM algorithm id rejected.
        let mut bad_kem = valid;
        bad_kem[6] = 99;
        assert!(matches!(
            SealedDraft::from_bytes(&bad_kem),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        // Reader header truncation rejected.
        let mut short_reader = Cursor::new(&b"VDRF\x00\x01"[..]);
        assert_eq!(
            SealedDraft::read_header_from_reader(&mut short_reader).unwrap_err(),
            CryptoError::TruncatedStream
        );
    }

    #[test]
    fn opacity_and_redacted_debug_never_expose_paths_filenames_or_plaintext() {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let canary_pt = b"ULTRA_SECRET_DRAFT_BODY_CANARY_99887766";
        let canary_file = "TopSecret-Merger-Model-2026.xlsx";
        let canary_path = "/Board/Confidential/TopSecret-Merger-Model-2026.xlsx";

        let pt = sample_plaintext(canary_pt);
        let meta = DraftMetadata::for_plaintext(
            canary_path,
            canary_file,
            DraftEditorKind::RichOffice,
            Some("blob_secret_base".to_owned()),
            4,
            2,
            Utc::now(),
            &pt,
        )
        .unwrap();

        let draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::ChaCha20Poly1305,
            Utc::now(),
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();
        let wire = draft.to_bytes().unwrap();

        for needle in [
            canary_pt.as_slice(),
            canary_file.as_bytes(),
            canary_path.as_bytes(),
            b"Board".as_slice(),
            b"Confidential".as_slice(),
        ] {
            assert!(
                !wire.windows(needle.len()).any(|w| w == needle),
                "canary bytes leaked into SealedDraft wire bytes!"
            );
        }

        let opened = draft
            .open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry)
            .unwrap();
        let debug_strings = [
            format!("{draft:?}"),
            format!("{:?}", draft.header()),
            format!("{meta:?}"),
            format!("{opened:?}"),
            format!("{:?}", DraftDeviceKeyPair::Hybrid(&kp)),
        ];
        for dbg in &debug_strings {
            for forbidden in [
                "ULTRA_SECRET_DRAFT_BODY_CANARY_99887766",
                canary_file,
                canary_path,
                "Confidential",
                "blob_secret_base",
            ] {
                assert!(
                    !dbg.contains(forbidden),
                    "forbidden sensitive string `{forbidden}` leaked into Debug output: {dbg}"
                );
            }
        }
    }

    #[test]
    fn purge_registry_scrubs_opened_draft_and_rejects_purged_plaintext_input() {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let mut pt = sample_plaintext(b"sensitive draft content");
        let meta = sample_metadata(&pt, Some("blob_xyz".to_owned()));

        let draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::Aes256Gcm,
            Utc::now(),
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();

        // Purged plaintext input must fail closed on seal.
        pt.purge();
        assert_eq!(
            SealedDraft::seal(
                &scope,
                &meta,
                &pt,
                DraftRecipientPublicKey::Hybrid(kp.public_key()),
                CipherSuite::Aes256Gcm,
                Utc::now(),
                MemoryLockPolicy::BestEffort,
                &registry,
            )
            .unwrap_err(),
            CryptoError::SecretPurged
        );

        let opened = draft
            .open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry)
            .unwrap();
        assert!(!opened.is_purged());
        let handle = registry.register_secret(opened);
        let report = registry.on_file_close();
        assert_eq!(report.purged_targets, 1);
        assert!(handle.is_purged());
        let post_read = handle.with_lock(|d| d.plaintext.try_as_slice().map(<[u8]>::len));
        assert_eq!(post_read, Err(CryptoError::SecretPurged));
    }

    #[test]
    fn hybrid_packed_v3_round_trip_anti_downgrade_purged_and_redacted_debug() {
        use crate::envelope::{
            PACKED_V3_KEYSTORE_PLAINTEXT_LEN, derive_hybrid_public_key_from_packed_v3,
        };

        let policy = MemoryLockPolicy::BestEffort;
        let mut packed = SecretBuffer::zeroed(PACKED_V3_KEYSTORE_PLAINTEXT_LEN, policy).unwrap();
        for (idx, b) in packed.as_mut_slice().iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            {
                *b = ((idx * 53) ^ 0xA7) as u8;
            }
        }
        let hybrid_pk = derive_hybrid_public_key_from_packed_v3(&packed).unwrap();
        let device_kp = DraftDeviceKeyPair::HybridPackedV3(&packed);
        assert!(device_kp.is_hybrid());
        assert_eq!(device_kp.policy(), policy);

        let dbg_str = format!("{device_kp:?}");
        assert!(dbg_str.contains("HybridPackedV3"));
        assert!(dbg_str.contains("is_locked"));
        assert!(dbg_str.contains("is_purged"));

        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let pt = sample_plaintext(b"keystore v3 zero-copy packed secret draft payload");
        let meta = sample_metadata(&pt, Some("blob_v3_base".to_owned()));

        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let sealed = SealedDraft::seal(
                &scope,
                &meta,
                &pt,
                DraftRecipientPublicKey::Hybrid(&hybrid_pk),
                suite,
                Utc::now(),
                policy,
                &registry,
            )
            .unwrap();

            // Custom SealedDraft::fmt::Debug must report lengths only, not raw ciphertext arrays.
            let sealed_dbg = format!("{sealed:?}");
            assert!(sealed_dbg.contains("encrypted_metadata_bytes"));
            assert!(sealed_dbg.contains("encrypted_body_bytes"));
            assert!(!sealed_dbg.contains("encrypted_body: ["));

            let wire = sealed.to_bytes().unwrap();
            let decoded = SealedDraft::from_bytes(&wire).unwrap();
            let opened = decoded.open(&scope, device_kp, &registry).unwrap();
            assert_eq!(opened.plaintext.as_slice(), pt.as_slice());
            assert_eq!(opened.metadata, meta);
        }

        // Anti-downgrade: classical .vdraft wrapped to v3 X25519 pubkey MUST fail closed.
        let classical_draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::ClassicalLegacyV1(&hybrid_pk.x25519),
            CipherSuite::Aes256Gcm,
            Utc::now(),
            policy,
            &registry,
        )
        .unwrap();
        assert!(matches!(
            classical_draft.open(&scope, device_kp, &registry),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        // Wrong-length packed buffer must fail closed.
        let short_packed = SecretBuffer::zeroed(64, policy).unwrap();
        let valid_v3_draft = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(&hybrid_pk),
            CipherSuite::Aes256Gcm,
            Utc::now(),
            policy,
            &registry,
        )
        .unwrap();
        assert!(matches!(
            valid_v3_draft.open(
                &scope,
                DraftDeviceKeyPair::HybridPackedV3(&short_packed),
                &registry,
            ),
            Err(CryptoError::InvalidKeyLength { .. })
        ));

        // Purged packed v3 SecretBuffer must fail closed with SecretPurged.
        packed.purge();
        let purged_dbg = format!("{:?}", DraftDeviceKeyPair::HybridPackedV3(&packed));
        assert!(purged_dbg.contains("is_purged: true"));
        assert!(matches!(
            valid_v3_draft.open(
                &scope,
                DraftDeviceKeyPair::HybridPackedV3(&packed),
                &registry
            ),
            Err(CryptoError::SecretPurged)
        ));
    }

    #[test]
    fn validate_open_preconditions_rejects_inner_stream_cipher_suite_mismatch() {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let registry = PurgeRegistry::new();
        let scope = sample_scope();
        let pt = sample_plaintext(b"suite parity verification");
        let meta = sample_metadata(&pt, None);

        let sealed = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::Aes256Gcm,
            Utc::now(),
            MemoryLockPolicy::BestEffort,
            &registry,
        )
        .unwrap();

        // StreamHeader layout: magic(4) | version(2) | suite_id(1) | ...
        // Flipping suite_id (byte 6) from Aes256Gcm (1) to ChaCha20Poly1305 (2) must be
        // rejected in validate_open_preconditions with EnvelopeValidationFailed.
        let mut mismatched_meta = sealed.clone();
        mismatched_meta.encrypted_metadata[6] = CipherSuite::ChaCha20Poly1305.id();
        assert!(matches!(
            mismatched_meta.open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));

        let mut mismatched_body = sealed;
        mismatched_body.encrypted_body[6] = CipherSuite::ChaCha20Poly1305.id();
        assert!(matches!(
            mismatched_body.open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry),
            Err(CryptoError::EnvelopeValidationFailed(_))
        ));
    }

    #[test]
    fn draft_metadata_rejects_control_and_unicode_bidi_characters() {
        let pt = sample_plaintext(b"bidi check");
        let now = Utc::now();

        for bad_name in [
            "invoice\u{202E}fdp.exe",
            "report\u{2066}hidden.docx",
            "memo\x07bell.txt",
            "notes\x1B[31mred.md",
            "del\x7Fchar.txt",
        ] {
            assert!(
                matches!(
                    DraftMetadata::for_plaintext(
                        "/Docs/Clean.txt",
                        bad_name,
                        DraftEditorKind::Basic,
                        None,
                        0,
                        1,
                        now,
                        &pt,
                    ),
                    Err(CryptoError::InvalidMetadata(_))
                ),
                "expected InvalidMetadata for filename `{bad_name:?}`"
            );
        }

        for bad_path in [
            "/Docs/\u{202E}fdp.exe",
            "/Folder\u{2067}/Doc.md",
            "/Docs/line\nbreak.md",
            "/Docs/tab\tchar.md",
        ] {
            assert!(
                matches!(
                    DraftMetadata::for_plaintext(
                        bad_path,
                        "Clean.md",
                        DraftEditorKind::MarkdownWiki,
                        None,
                        0,
                        1,
                        now,
                        &pt,
                    ),
                    Err(CryptoError::InvalidMetadata(_))
                ),
                "expected InvalidMetadata for virtual_path `{bad_path:?}`"
            );
        }
    }
}
