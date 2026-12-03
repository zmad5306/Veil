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

pub use aead::{CipherSuite, ENVELOPE_FORMAT_VERSION, KEY_LEN, NONCE_LEN, TAG_LEN};
pub use envelope::{
    ClientKeyPair, EnvelopeScope, FileKeyEnvelope, KEY_ENVELOPE_VERSION, KdfParams,
    KeyWrapAlgorithm, MAX_HKDF_OUTPUT_LEN, MIN_KDF_SALT_LEN, WorkspaceFileKeyEnvelope,
    WorkspaceKeyEnvelope, WrapOptions, WrappedKeyEnvelope, X25519_PUBLIC_KEY_LEN,
    X25519_SECRET_KEY_LEN, X25519PublicKey, X25519SecretKey, derive_master_key, derive_subkey,
    generate_symmetric_key, unwrap_key, unwrap_key_with_policy, wrap_key, wrap_key_with_options,
};
pub use error::CryptoError;
pub use memory::{
    LockedBuffer, MemoryLockPolicy, PurgeReason, PurgeRegistry, PurgeReport, Purgeable,
    SecretBuffer, SecretBytes, SharedSecretHandle, SignalPurgeGuard, TerminationPurgeGuard,
    record_termination_signal,
};
pub use metadata::EncryptedMetadata;
