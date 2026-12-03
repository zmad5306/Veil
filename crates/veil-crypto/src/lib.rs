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
    decrypt_stream, derive_chunk_nonce, encrypt_bytes, encrypt_bytes_chunked, encrypt_stream,
    generate_nonce, inspect_header, reencrypt_with_nonce_rotation, rotate_payload_key,
    rotate_stream,
};
pub use envelope::{KeyWrapAlgorithm, WrappedKeyEnvelope};
pub use error::CryptoError;
pub use memory::{MemoryLockPolicy, SecretBytes};
pub use metadata::{
    BlobNamingKey, DocumentMetadata, EncryptedMetadata, MAX_OPAQUE_BLOB_NAME_LEN, METADATA_MAGIC,
    METADATA_SCHEMA_VERSION, OPAQUE_BLOB_PREFIX, OpaqueBlobName, SEALED_BLOB_MAGIC,
    SEALED_BLOB_VERSION, SealedBlob, decrypt_sealed_blob_metadata, open_blob_stream,
    seal_blob_stream,
};
