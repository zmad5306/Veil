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
pub use envelope::{KeyWrapAlgorithm, WrappedKeyEnvelope};
pub use error::CryptoError;
pub use memory::{MemoryLockPolicy, SecretBytes};
pub use metadata::EncryptedMetadata;
