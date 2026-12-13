//! Zero-knowledge cryptographic primitives and memory hygiene for Veil.
//!
//! # Safety Policy
//! This crate inherits the workspace-wide `unsafe_code = "deny"` lint.
//! Only the explicitly audited [`memory`] module may scope `#[allow(unsafe_code)]`
//! for OS-level memory pinning (`mlock` / `VirtualLock`) with mandatory
//! `// SAFETY:` proofs enforced by `clippy::undocumented_unsafe_blocks`.

pub mod aead;
pub mod envelope;
pub mod error;
pub mod memory;
pub mod metadata;

pub use aead::{
    ChunkDecryptor, ChunkEncryptor, CipherSuite, DEFAULT_CHUNK_SIZE, ENVELOPE_FORMAT_VERSION,
    HEADER_LEN, KEY_LEN, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, NONCE_LEN, PAYLOAD_CONTENT_TYPE,
    PayloadKey, STREAM_MAGIC, StreamHeader, TAG_LEN, ZeroizingPlaintext, decrypt_bytes,
    decrypt_bytes_pinned, decrypt_bytes_with_policy, decrypt_stream, derive_chunk_nonce,
    encrypt_bytes, encrypt_bytes_chunked, encrypt_bytes_pinned, encrypt_bytes_with_policy,
    encrypt_stream, generate_nonce, inspect_header, reencrypt_with_nonce_rotation,
    rotate_payload_key, rotate_stream,
};
pub use envelope::{
    ClientKeyPair, EnvelopeScope, FileKeyEnvelope, HybridClientKeyPair, HybridPublicKey,
    KEY_ENVELOPE_VERSION, KdfParams, KeyWrapAlgorithm, MAX_HKDF_OUTPUT_LEN,
    MAX_WORKSPACE_KEY_CHAIN_LINKS, MIN_KDF_SALT_LEN, ML_KEM_768_CIPHERTEXT_LEN,
    ML_KEM_768_PUBLIC_KEY_LEN, ML_KEM_768_SEED_LEN, ML_KEM_768_SHARED_SECRET_LEN,
    MlKem768Ciphertext, MlKem768PublicKey, MlKem768SecretSeed, WorkspaceFileKeyEnvelope,
    WorkspaceKeyEnvelope, WorkspaceWrappedDek, WrapOptions, WrappedKeyEnvelope,
    WrappedWorkspaceKeyLink, X25519_PUBLIC_KEY_LEN, X25519_SECRET_KEY_LEN, X25519PublicKey,
    X25519SecretKey, derive_master_key, derive_subkey, generate_symmetric_key,
    resolve_workspace_key_version, unwrap_key, unwrap_key_hybrid, unwrap_key_hybrid_with_policy,
    unwrap_key_with_policy, wrap_key, wrap_key_hybrid, wrap_key_hybrid_with_options,
    wrap_key_with_options,
};
pub use error::CryptoError;
pub use memory::{
    LockedBuffer, MemoryLockPolicy, PurgeReason, PurgeRegistry, PurgeReport, Purgeable,
    SecretBuffer, SecretBytes, SharedSecretHandle, SignalPurgeGuard, TerminationPurgeGuard,
    record_termination_signal,
};
pub use metadata::{
    BlobNamingKey, DocumentMetadata, EncryptedMetadata, EncryptedWorkspaceManifest,
    MANIFEST_RESOURCE_ATTR_PREFIX, MANIFEST_SHARES_ATTR_PREFIX, MAX_CUSTOM_ATTRIBUTES,
    MAX_FOLDER_PATH_SEGMENTS, MAX_FOLDER_SEGMENT_BYTES, MAX_OPAQUE_BLOB_NAME_LEN,
    MAX_OPAQUE_WORKSPACE_ID_LEN, MAX_ORIGINAL_FILENAME_BYTES, MAX_VIRTUAL_PATH_BYTES,
    MAX_VIRTUAL_PATH_SEGMENT_BYTES, MAX_VIRTUAL_PATH_SEGMENTS,
    MAX_WORKSPACE_MANIFEST_CUSTOM_ATTRIBUTES, MAX_WORKSPACE_MANIFEST_ENTRIES,
    MAX_WORKSPACE_MANIFEST_FOLDERS, METADATA_MAGIC, METADATA_SCHEMA_VERSION, ManifestDeleteResult,
    ManifestFolderAddResult, ManifestItemKind, ManifestMoveResult, ManifestMutationError,
    ManifestRenameResult, OPAQUE_BLOB_PREFIX, OPAQUE_WORKSPACE_PREFIX, OpaqueBlobName,
    SEALED_BLOB_MAGIC, SEALED_BLOB_VERSION, SealedBlob, WORKSPACE_MANIFEST_MAGIC,
    WORKSPACE_MANIFEST_SCHEMA_VERSION, WorkspaceId, WorkspaceManifest,
    contains_forbidden_control_or_bidi, decode_percent_strict_bounded,
    decrypt_sealed_blob_metadata, is_reserved_manifest_name, is_windows_reserved_device_name,
    open_blob_stream, seal_blob_stream, validate_folder_path, validate_folder_segment,
};
