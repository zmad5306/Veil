//! Pluggable blind encrypted-blob storage layer for Veil.
//!
//! This crate operates exclusively on opaque [`BlobId`]s and raw ciphertext byte
//! streams. It never handles plaintext filenames, document content, or
//! cryptographic keys.

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod mock;
pub mod sync;

pub use backend::{BlobId, BlobMetadata, StorageBackend, VersionToken};
pub use error::StorageError;
pub use mock::InMemoryBlobStore;
pub use sync::{SyncEvent, SyncState};
