//! Zero-knowledge cryptographic primitives and memory hygiene for Veil.
//!
//! # Safety Policy
//! This crate inherits the workspace-wide `unsafe_code = "deny"` lint.
//! Only the explicitly audited [`memory`] module may scope `#[allow(unsafe_code)]`
//! for OS-level memory pinning (`mlock` / `VirtualLock`) with mandatory
//! `// SAFETY:` proofs enforced by `clippy::undocumented_unsafe_blocks`.

pub mod aead;
#[forbid(unsafe_code)]
pub mod draft;
pub mod envelope;
pub mod error;
pub mod memory;
pub mod metadata;
pub mod signing;

pub use aead::{
    ChunkDecryptor, ChunkEncryptor, CipherSuite, DEFAULT_CHUNK_SIZE, ENVELOPE_FORMAT_VERSION,
    HEADER_LEN, KEY_LEN, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, NONCE_LEN, PAYLOAD_CONTENT_TYPE,
    PayloadKey, STREAM_MAGIC, StreamHeader, TAG_LEN, ZeroizingPlaintext, decrypt_bytes,
    decrypt_bytes_pinned, decrypt_bytes_with_policy, decrypt_stream, derive_chunk_nonce,
    encrypt_bytes, encrypt_bytes_chunked, encrypt_bytes_pinned, encrypt_bytes_with_policy,
    encrypt_stream, generate_nonce, inspect_header, reencrypt_with_nonce_rotation,
    rotate_payload_key, rotate_stream,
};
pub use draft::{
    DRAFT_AAD_DOMAIN, DraftDeviceKeyPair, DraftEditorKind, DraftHeader, DraftMetadata,
    DraftRecipientPublicKey, DraftScope, MAX_DRAFT_HEADER_WIRE_BYTES, MAX_DRAFT_OPAQUE_ID_LEN,
    MAX_DRAFT_PLAINTEXT_BYTES, MAX_ENCRYPTED_DRAFT_BODY_LEN, MAX_ENCRYPTED_DRAFT_METADATA_LEN,
    MAX_SEALED_DRAFT_WIRE_BYTES, OPAQUE_DRAFT_ID_PREFIX, OpenedDraft, SEALED_DRAFT_VERSION,
    SealedDraft, VEIL_DRAFT_MAGIC, derive_opaque_draft_id, is_valid_opaque_draft_id,
};
pub use envelope::{
    ClientKeyPair, EnvelopeScope, FileKeyEnvelope, HybridClientKeyPair, HybridPublicKey,
    KEY_ENVELOPE_VERSION, KdfParams, KeyWrapAlgorithm, MAX_HKDF_OUTPUT_LEN,
    MAX_WORKSPACE_KEY_CHAIN_LINKS, MIN_KDF_SALT_LEN, ML_KEM_768_CIPHERTEXT_LEN,
    ML_KEM_768_PUBLIC_KEY_LEN, ML_KEM_768_SEED_LEN, ML_KEM_768_SHARED_SECRET_LEN,
    MlKem768Ciphertext, MlKem768PublicKey, MlKem768SecretSeed, PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
    WorkspaceFileKeyEnvelope, WorkspaceKeyEnvelope, WorkspaceWrappedDek, WrapOptions,
    WrappedKeyEnvelope, WrappedWorkspaceKeyLink, X25519_PUBLIC_KEY_LEN, X25519_SECRET_KEY_LEN,
    X25519PublicKey, X25519SecretKey, derive_hybrid_public_key_from_packed_v3, derive_master_key,
    derive_mlkem768_public_key_from_seed, derive_subkey, derive_x25519_public_key_from_scalar,
    generate_symmetric_key, resolve_workspace_key_version, scrub_stack_frame, unwrap_key,
    unwrap_key_from_packed_v3_with_policy, unwrap_key_hybrid,
    unwrap_key_hybrid_from_packed_v3_with_policy, unwrap_key_hybrid_with_policy,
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
pub use signing::{
    DEVICE_SELF_POP_SIGNING_DOMAIN, ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN,
    ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
    HTTP_DPOP_SIGNING_DOMAIN, PACKED_V3_ED25519_SEED_OFFSET, SIGNING_ALGORITHM_ED25519,
    SIGNING_ALGORITHM_ED25519_MLDSA65, SIGNING_ALGORITHM_ED25519_MLDSA65_WIRE_ID,
    SIGNING_ALGORITHM_ED25519_WIRE_ID, ed25519_sign_with_packed_v3, ed25519_sign_with_seed,
    ed25519_verifying_key_from_packed_v3, ed25519_verifying_key_from_seed, sha256_digest,
    sha256_hex_lower,
};
