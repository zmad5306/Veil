//! Normalized storage synchronization states and events.

use crate::BlobId;

/// High-level synchronization posture reported by a storage driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    /// Local and remote opaque blobs are in agreement.
    Synced,
    /// Transfer or reconciliation is currently in flight.
    Syncing,
    /// Concurrent divergent versions require resolution.
    Conflict,
    /// Storage backend is unreachable; operating offline.
    Offline,
    /// Unrecoverable or transient driver error.
    Error(String),
}

/// Normalized event emitted by storage watchers (e.g., Nextcloud sync folder observer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncEvent {
    /// Opaque blob affected by this sync state transition.
    pub blob_id: BlobId,
    /// New observed synchronization state.
    pub state: SyncState,
}
