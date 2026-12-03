//! Pluggable blind encrypted-blob storage layer for Veil.
//!
//! This crate operates exclusively on opaque [`BlobId`]s and raw ciphertext byte
//! streams (`application/octet-stream`). It never handles plaintext filenames,
//! document content, or cryptographic keys (HLR §2, §4, §6).

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod mock;
pub mod stream;
pub mod sync;

pub use backend::{
    BlobId, BlobMetadata, BlobObject, MAX_BLOB_ID_LEN, MAX_VERSION_TOKEN_LEN, StorageBackend,
    VersionToken, WriteCondition,
};
pub use error::StorageError;
pub use mock::{
    DEFAULT_CLOCK_STEP_MS, DEFAULT_EPOCH_MS, DEFAULT_EVENT_CAPACITY, InMemoryBlobStore, MockConfig,
};
pub use stream::{AsyncByteStream, BLOB_CONTENT_TYPE, BlobStream, BoxFuture};
pub use sync::{AsyncSyncEventStream, ConflictDetail, SyncEvent, SyncEventStream, SyncState};
