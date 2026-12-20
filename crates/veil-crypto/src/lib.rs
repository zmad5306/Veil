//! Zero-knowledge cryptographic primitives and memory hygiene for Veil.
//!
//! # Safety Policy
//! This crate inherits the workspace-wide `unsafe_code = "deny"` lint.
//! Only the explicitly audited [`memory`] module may scope `#[allow(unsafe_code)]`
//! for OS-level memory pinning (`mlock` / `VirtualLock`) with mandatory
//! `// SAFETY:` proofs enforced by `clippy::undocumented_unsafe_blocks`.

pub mod aead;
#[forbid(unsafe_code)]
pub mod audit_checkpoint;
#[forbid(unsafe_code)]
pub mod blob_commitment;
#[forbid(unsafe_code)]
pub mod draft;
pub mod envelope;
pub mod error;
pub mod memory;
pub mod metadata;
#[forbid(unsafe_code)]
pub mod roster;
#[forbid(unsafe_code)]
pub mod sas;
pub mod signing;
#[forbid(unsafe_code)]
pub mod wkek_commitment;

pub use aead::{
    ChunkDecryptor, ChunkEncryptor, CipherSuite, DEFAULT_CHUNK_SIZE, ENVELOPE_FORMAT_VERSION,
    HEADER_LEN, KEY_LEN, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, NONCE_LEN, PAYLOAD_CONTENT_TYPE,
    PayloadKey, STREAM_MAGIC, StreamHeader, TAG_LEN, ZeroizingPlaintext, decrypt_bytes,
    decrypt_bytes_pinned, decrypt_bytes_with_policy, decrypt_stream, derive_chunk_nonce,
    encrypt_bytes, encrypt_bytes_chunked, encrypt_bytes_pinned, encrypt_bytes_with_policy,
    encrypt_stream, generate_nonce, inspect_header, reencrypt_with_nonce_rotation,
    rotate_payload_key, rotate_stream,
};
pub use audit_checkpoint::{
    AUDIT_CHECKPOINT_DOMAIN, AUDIT_CHECKPOINT_FORMAT_VERSION, AUDIT_CHECKPOINT_HASH_DOMAIN,
    SignedAuditCheckpoint, UnsignedAuditCheckpoint, compute_audit_checkpoint_hash,
    decode_audit_checkpoint_transcript, encode_audit_checkpoint_transcript, sign_audit_checkpoint,
    verify_audit_checkpoint, verify_audit_checkpoint_transition,
};
pub use blob_commitment::{
    BLOB_FRESHNESS_COMMITMENT_DOMAIN, BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION,
    SignedBlobFreshnessCommitment, UnsignedBlobFreshnessCommitment,
    decode_blob_freshness_commitment_transcript, encode_blob_freshness_commitment_transcript,
    sign_blob_freshness_commitment, sign_blob_freshness_commitment_with_packed_v3,
    verify_blob_freshness_commitment,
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
pub use roster::{
    DEVICE_ROSTER_FORMAT_VERSION, DEVICE_ROSTER_HASH_DOMAIN, DEVICE_ROSTER_STATEMENT_DOMAIN,
    DeviceRosterEntry, DeviceRosterStatement, RosterDeviceStatus, UnsignedDeviceRosterStatement,
    UnsignedWorkspaceAuthorityStatement, WORKSPACE_AUTHORITY_FORMAT_VERSION,
    WORKSPACE_AUTHORITY_HASH_DOMAIN, WORKSPACE_AUTHORITY_STATEMENT_DOMAIN,
    WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement,
    decode_device_roster_transcript, decode_workspace_authority_transcript,
    encode_device_roster_transcript, encode_workspace_authority_transcript,
    hash_device_roster_statement, hash_device_roster_transcript_bytes,
    hash_workspace_authority_statement, hash_workspace_authority_transcript_bytes,
    sign_device_roster_statement, sign_workspace_authority_statement, verify_device_roster_chain,
    verify_device_roster_statement, verify_device_roster_transition,
    verify_workspace_authority_chain, verify_workspace_authority_statement,
    verify_workspace_authority_transition,
};
pub use sas::{
    BECH32_MAX_LEN, BECH32M_CONST, DEVICE_PAIRING_SAS_DOMAIN, IDENTITY_SAS_DOMAIN,
    RECOVERY_KEY_BECH32M_HRP, RECOVERY_KEY_BECH32M_LEN, RECOVERY_KEY_LEN,
    RECOVERY_ROOT_SEED_HKDF_SALT, SAS_FORMATTED_LEN, SAS_TRUNCATED_BYTES,
    compute_device_pairing_digest, compute_device_pairing_sas, compute_identity_sas,
    compute_identity_sas_digest, constant_time_eq_bytes, constant_time_eq_digest,
    decode_recovery_key_bech32m, derive_recovery_ed25519_key, derive_recovery_root_seed,
    encode_base32_rfc4648, encode_recovery_key_bech32m, format_device_pairing_sas_from_digest,
    format_sas_8x4, generate_recovery_key, normalize_sas_code, verify_device_pairing_digest,
    verify_device_pairing_sas, verify_sas_constant_time,
};
pub use signing::{
    DEVICE_SELF_POP_SIGNING_DOMAIN, ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN,
    ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
    HTTP_DPOP_SIGNING_DOMAIN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
    PACKED_V3_ED25519_SEED_OFFSET, RosterKemAlgorithm, SIGNING_ALGORITHM_ED25519,
    SIGNING_ALGORITHM_ED25519_MLDSA65, SIGNING_ALGORITHM_ED25519_MLDSA65_WIRE_ID,
    SIGNING_ALGORITHM_ED25519_WIRE_ID, SigningAlgorithm, ed25519_sign_with_packed_v3,
    ed25519_sign_with_seed, ed25519_verifying_key_from_packed_v3, ed25519_verifying_key_from_seed,
    sha256_digest, sha256_hex_lower,
};
pub use wkek_commitment::{
    UnsignedWkekEpochCommitment, WKEK_EPOCH_COMMITMENT_DOMAIN,
    WKEK_EPOCH_COMMITMENT_FORMAT_VERSION, WKEK_EPOCH_COMMITMENT_HASH_DOMAIN,
    WKEK_KEY_COMMITMENT_INFO_PREFIX, WKEK_KEY_COMMITMENT_SALT, WKEK_RECIPIENT_ROSTER_DOMAIN,
    WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture, compute_recipient_devices_hash,
    compute_wkek_key_commitment, decode_wkek_epoch_commitment_transcript,
    encode_wkek_epoch_commitment_transcript, hash_wkek_epoch_commitment,
    hash_wkek_epoch_commitment_transcript_bytes, sign_wkek_epoch_commitment,
    sign_wkek_epoch_commitment_with_packed_v3, validate_recipient_devices_for_posture,
    verify_wkek_epoch_commitment, verify_wkek_epoch_commitment_against_prev_pin,
    verify_wkek_epoch_commitment_transition, verify_wkek_key_commitment,
};
