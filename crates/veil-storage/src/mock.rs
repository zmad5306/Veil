//! Deterministic in-memory mock storage backend for unit and integration testing.
//!
//! [`InMemoryBlobStore`] implements the full async [`StorageBackend`] contract
//! strictly in memory with:
//! - Deterministic monotonic version tokens (`v1`, `v2`, ...) that never reuse
//!   revisions after deletion (preventing ABA concurrency bugs).
//! - Deterministic `BTreeMap` blob ordering and controllable logical clock.
//! - Real `Waker`-driven bounded broadcast channels for [`StorageBackend::watch_sync_state`],
//!   including multi-subscriber fan-out and deterministic [`StorageError::WatchLagged`] detection.
//! - Built-in helpers for simulating offline transitions, transient faults, remote
//!   concurrent writes, and Nextcloud-style conflict scenarios.

use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use crate::{
    AsyncSyncEventStream, BlobId, BlobMetadata, BlobObject, BlobStream, BoxFuture, ConflictDetail,
    StorageBackend, StorageError, SyncEvent, SyncEventStream, SyncState, VersionToken,
    WriteCondition,
};

/// Default bounded broadcast ring-buffer capacity for [`InMemoryBlobStore`] watchers.
pub const DEFAULT_EVENT_CAPACITY: usize = 256;

/// Default deterministic starting UTC timestamp (`2026-01-01T00:00:00Z` in milliseconds).
pub const DEFAULT_EPOCH_MS: u64 = 1_767_225_600_000;

/// Default deterministic clock increment applied on mutations and events (1 second).
pub const DEFAULT_CLOCK_STEP_MS: u64 = 1_000;

/// Configuration options for [`InMemoryBlobStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockConfig {
    /// Maximum number of sync events buffered per watcher before [`StorageError::WatchLagged`].
    pub event_capacity: usize,
    /// Optional chunk size used by `get_blob` to simulate multi-chunk streaming reads.
    pub read_chunk_size: Option<usize>,
    /// When `true` (default), mutations automatically emit normalized `Syncing`/`Synced`/`Conflict` events.
    pub auto_sync_events: bool,
    /// Initial deterministic logical clock value (milliseconds since Unix epoch).
    pub initial_timestamp_ms: u64,
    /// Deterministic increment added to the logical clock on each mutation or emitted event.
    pub clock_step_ms: u64,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            event_capacity: DEFAULT_EVENT_CAPACITY,
            read_chunk_size: None,
            auto_sync_events: true,
            initial_timestamp_ms: DEFAULT_EPOCH_MS,
            clock_step_ms: DEFAULT_CLOCK_STEP_MS,
        }
    }
}

#[derive(Debug, Clone)]
struct StoredEntry {
    ciphertext: Vec<u8>,
    revision: u64,
    updated_at_ms: u64,
}

impl StoredEntry {
    fn metadata(&self, id: &BlobId) -> BlobMetadata {
        BlobMetadata {
            id: id.clone(),
            size_bytes: u64::try_from(self.ciphertext.len()).unwrap_or(u64::MAX),
            version: VersionToken::from_revision(self.revision),
            updated_at_ms: self.updated_at_ms,
        }
    }
}

#[derive(Debug)]
struct StoreState {
    entries: BTreeMap<BlobId, StoredEntry>,
    revision_high_water: BTreeMap<BlobId, u64>,
    blob_sync_states: BTreeMap<BlobId, SyncState>,
    backend_sync_state: SyncState,
    offline: bool,
    clock_ms: u64,
    clock_step_ms: u64,
    auto_sync_events: bool,
    read_chunk_size: Option<usize>,
    fault_queue: VecDeque<StorageError>,
}

impl StoreState {
    fn new(config: &MockConfig) -> Self {
        Self {
            entries: BTreeMap::new(),
            revision_high_water: BTreeMap::new(),
            blob_sync_states: BTreeMap::new(),
            backend_sync_state: SyncState::Synced,
            offline: false,
            clock_ms: config.initial_timestamp_ms,
            clock_step_ms: config.clock_step_ms,
            auto_sync_events: config.auto_sync_events,
            read_chunk_size: config.read_chunk_size.map(|size| size.max(1)),
            fault_queue: VecDeque::new(),
        }
    }

    fn tick_clock(&mut self) -> u64 {
        self.clock_ms = self.clock_ms.saturating_add(self.clock_step_ms);
        self.clock_ms
    }

    fn next_revision_for(&mut self, id: &BlobId) -> u64 {
        let next = self
            .revision_high_water
            .get(id)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.revision_high_water.insert(id.clone(), next);
        next
    }

    fn take_fault(&mut self) -> Option<StorageError> {
        self.fault_queue.pop_front()
    }
}

#[derive(Debug)]
struct EventBroker {
    capacity: usize,
    next_sequence: u64,
    next_subscriber_id: u64,
    closed: bool,
    buffer: VecDeque<(u64, SyncEvent)>,
    wakers: BTreeMap<u64, Waker>,
}

impl EventBroker {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_sequence: 1,
            next_subscriber_id: 1,
            closed: false,
            buffer: VecDeque::new(),
            wakers: BTreeMap::new(),
        }
    }

    fn publish_event(
        &mut self,
        blob_id: Option<BlobId>,
        state: SyncState,
        version: Option<VersionToken>,
        conflict: Option<ConflictDetail>,
        timestamp_ms: u64,
    ) -> (SyncEvent, Vec<Waker>) {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);

        let event = SyncEvent {
            blob_id,
            state,
            version,
            conflict,
            sequence,
            timestamp_ms,
        };

        self.buffer.push_back((sequence, event.clone()));
        while self.buffer.len() > self.capacity {
            let _ = self.buffer.pop_front();
        }

        let wakers = self.drain_wakers();
        (event, wakers)
    }

    fn subscribe(&mut self) -> (u64, u64) {
        let subscriber_id = self.next_subscriber_id;
        self.next_subscriber_id = self.next_subscriber_id.saturating_add(1);
        (subscriber_id, self.next_sequence)
    }

    fn close(&mut self) -> Vec<Waker> {
        self.closed = true;
        self.drain_wakers()
    }

    fn drain_wakers(&mut self) -> Vec<Waker> {
        let mut drained = Vec::with_capacity(self.wakers.len());
        while let Some((_, waker)) = self.wakers.pop_first() {
            drained.push(waker);
        }
        drained
    }
}

#[derive(Debug)]
struct MockInner {
    state: RwLock<StoreState>,
    broker: Mutex<EventBroker>,
}

/// Deterministic, thread-safe in-memory blind blob store implementing [`StorageBackend`].
///
/// Cloning [`InMemoryBlobStore`] creates a new handle sharing the exact same underlying
/// state and sync-event broker, allowing test harnesses to pass one handle to the
/// component under test while injecting remote updates, conflicts, faults, or offline
/// transitions from another handle.
#[derive(Debug, Clone)]
pub struct InMemoryBlobStore {
    inner: Arc<MockInner>,
}

impl Default for InMemoryBlobStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBlobStore {
    /// Creates an empty in-memory blind blob store with [`MockConfig::default`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(&MockConfig::default())
    }

    /// Creates an empty in-memory blind blob store with custom [`MockConfig`].
    #[must_use]
    pub fn with_config(config: &MockConfig) -> Self {
        Self {
            inner: Arc::new(MockInner {
                state: RwLock::new(StoreState::new(config)),
                broker: Mutex::new(EventBroker::new(config.event_capacity)),
            }),
        }
    }

    /// Creates a store configured with a specific watch broadcast buffer capacity.
    #[must_use]
    pub fn with_event_capacity(capacity: usize) -> Self {
        let config = MockConfig {
            event_capacity: capacity,
            ..MockConfig::default()
        };
        Self::with_config(&config)
    }

    /// Creates a store whose `get_blob` stream splits ciphertext into `chunk_size`-byte chunks.
    #[must_use]
    pub fn with_read_chunk_size(chunk_size: usize) -> Self {
        let config = MockConfig {
            read_chunk_size: Some(chunk_size.max(1)),
            ..MockConfig::default()
        };
        Self::with_config(&config)
    }

    /// Returns the number of currently stored opaque blobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read_state_infallible().entries.len()
    }

    /// Returns `true` if no opaque blobs are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the current deterministic logical clock timestamp in milliseconds.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.read_state_infallible().clock_ms
    }

    /// Sets the deterministic logical clock to an explicit UTC millisecond timestamp.
    pub fn set_clock_ms(&self, timestamp_ms: u64) {
        self.write_state_infallible().clock_ms = timestamp_ms;
    }

    /// Advances the deterministic logical clock by `delta_ms` milliseconds.
    #[allow(clippy::must_use_candidate)]
    pub fn advance_clock_ms(&self, delta_ms: u64) -> u64 {
        let mut state = self.write_state_infallible();
        state.clock_ms = state.clock_ms.saturating_add(delta_ms);
        state.clock_ms
    }

    /// Returns whether the mock backend is currently simulating offline mode.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        self.read_state_infallible().offline
    }

    /// Returns the most recent backend-wide normalized [`SyncState`].
    #[must_use]
    pub fn current_sync_state(&self) -> SyncState {
        self.read_state_infallible().backend_sync_state.clone()
    }

    /// Returns the most recent normalized [`SyncState`] recorded for a specific [`BlobId`].
    #[must_use]
    pub fn blob_sync_state(&self, id: &BlobId) -> Option<SyncState> {
        self.read_state_infallible()
            .blob_sync_states
            .get(id)
            .cloned()
    }

    /// Toggles simulated offline posture and emits a corresponding backend-wide [`SyncEvent`].
    ///
    /// While offline, CRUD operations (`get_blob`, `put_blob_atomic`, `delete_blob`,
    /// `list_blobs`) deterministically fail with [`StorageError::Offline`].
    #[allow(clippy::must_use_candidate)]
    pub fn set_offline(&self, offline: bool) -> SyncEvent {
        let new_state = if offline {
            SyncState::Offline
        } else {
            SyncState::Synced
        };

        let (event, wakers) = {
            let mut state = self.write_state_infallible();
            state.offline = offline;
            state.backend_sync_state = new_state.clone();
            let ts = state.tick_clock();
            self.lock_broker()
                .publish_event(None, new_state, None, None, ts)
        };
        wake_all(wakers);
        event
    }

    /// Enqueues a synthetic [`StorageError`] to be returned by the next backend operation
    /// in FIFO order.
    pub fn enqueue_fault(&self, err: StorageError) {
        self.write_state_infallible().fault_queue.push_back(err);
    }

    /// Clears all queued synthetic faults.
    pub fn clear_faults(&self) {
        self.write_state_infallible().fault_queue.clear();
    }

    /// Injects an arbitrary normalized [`SyncEvent`] into all active watchers.
    #[allow(clippy::must_use_candidate)]
    pub fn emit_sync_event(
        &self,
        blob_id: Option<BlobId>,
        sync_state: SyncState,
        version: Option<VersionToken>,
    ) -> SyncEvent {
        let (event, wakers) = {
            let mut state = self.write_state_infallible();
            if let Some(ref id) = blob_id {
                state
                    .blob_sync_states
                    .insert(id.clone(), sync_state.clone());
            } else {
                state.backend_sync_state = sync_state.clone();
            }
            let ts = state.tick_clock();
            self.lock_broker()
                .publish_event(blob_id, sync_state, version, None, ts)
        };
        wake_all(wakers);
        event
    }

    /// Injects a structured [`SyncState::Conflict`] event with explicit [`ConflictDetail`].
    #[allow(clippy::must_use_candidate)]
    pub fn emit_conflict_event(&self, blob_id: BlobId, detail: ConflictDetail) -> SyncEvent {
        let version = detail.remote_version.clone();
        let (event, wakers) = {
            let mut state = self.write_state_infallible();
            state
                .blob_sync_states
                .insert(blob_id.clone(), SyncState::Conflict);
            let ts = state.tick_clock();
            self.lock_broker().publish_event(
                Some(blob_id),
                SyncState::Conflict,
                version,
                Some(detail),
                ts,
            )
        };
        wake_all(wakers);
        event
    }

    /// Simulates a remote peer writing a new revision of `id` directly to the backend,
    /// bypassing the local client's cached version token and emitting a `Synced` event.
    ///
    /// Subsequent local writes holding the old [`VersionToken`] will deterministically fail
    /// with [`StorageError::Conflict`].
    pub fn simulate_remote_put(&self, id: BlobId, ciphertext: impl Into<Vec<u8>>) -> BlobMetadata {
        let bytes = ciphertext.into();
        let (meta, wakers) = {
            let mut state = self.write_state_infallible();
            let revision = state.next_revision_for(&id);
            let ts = state.tick_clock();
            let entry = StoredEntry {
                ciphertext: bytes,
                revision,
                updated_at_ms: ts,
            };
            let meta = entry.metadata(&id);
            state.entries.insert(id.clone(), entry);
            state.blob_sync_states.insert(id.clone(), SyncState::Synced);
            let (_, wakers) = self.lock_broker().publish_event(
                Some(id),
                SyncState::Synced,
                Some(meta.version.clone()),
                None,
                ts,
            );
            (meta, wakers)
        };
        wake_all(wakers);
        meta
    }

    /// Simulates a remote peer deleting `id` directly from the backend and emitting a `Synced` event.
    pub fn simulate_remote_delete(&self, id: &BlobId) -> Result<(), StorageError> {
        let wakers = {
            let mut state = self.write_state_infallible();
            if state.entries.remove(id).is_none() {
                return Err(StorageError::NotFound(id.as_str().to_owned()));
            }
            state.blob_sync_states.remove(id);
            let ts = state.tick_clock();
            let (_, wakers) = self.lock_broker().publish_event(
                Some(id.clone()),
                SyncState::Synced,
                None,
                None,
                ts,
            );
            wakers
        };
        wake_all(wakers);
        Ok(())
    }

    /// Simulates a concurrent divergent conflict on an existing blob `id`.
    ///
    /// Advances `id` to a new remote version holding `remote_ciphertext`, optionally
    /// stores the divergent artifact under `conflicting_blob_id` (modeling Nextcloud
    /// conflict copies as opaque blobs), updates the blob's sync state to
    /// [`SyncState::Conflict`], and emits a normalized conflict [`SyncEvent`].
    pub fn simulate_conflict(
        &self,
        id: &BlobId,
        remote_ciphertext: impl Into<Vec<u8>>,
        conflicting_blob_id: Option<BlobId>,
    ) -> Result<(BlobMetadata, SyncEvent), StorageError> {
        let remote_bytes = remote_ciphertext.into();
        let (meta, event, wakers) = {
            let mut state = self.write_state_infallible();
            let local_entry = state
                .entries
                .get(id)
                .cloned()
                .ok_or_else(|| StorageError::NotFound(id.as_str().to_owned()))?;

            if let Some(ref conflict_id) = conflicting_blob_id {
                if conflict_id == id {
                    return Err(StorageError::InvalidBlobId(format!(
                        "{} (conflicting_blob_id must differ from target blob id)",
                        conflict_id.as_str()
                    )));
                }
                if let Some(existing_conflict) = state.entries.get(conflict_id) {
                    return Err(StorageError::Conflict {
                        blob_id: conflict_id.as_str().to_owned(),
                        expected: None,
                        actual: Some(
                            VersionToken::from_revision(existing_conflict.revision).into_inner(),
                        ),
                    });
                }
            }

            let local_version = VersionToken::from_revision(local_entry.revision);

            let remote_revision = state.next_revision_for(id);
            let ts = state.tick_clock();
            let remote_entry = StoredEntry {
                ciphertext: remote_bytes,
                revision: remote_revision,
                updated_at_ms: ts,
            };
            let remote_meta = remote_entry.metadata(id);
            state.entries.insert(id.clone(), remote_entry);

            if let Some(ref conflict_id) = conflicting_blob_id {
                let conflict_rev = state.next_revision_for(conflict_id);
                state.entries.insert(
                    conflict_id.clone(),
                    StoredEntry {
                        ciphertext: local_entry.ciphertext,
                        revision: conflict_rev,
                        updated_at_ms: ts,
                    },
                );
                state
                    .blob_sync_states
                    .insert(conflict_id.clone(), SyncState::Conflict);
            }

            state
                .blob_sync_states
                .insert(id.clone(), SyncState::Conflict);

            let mut detail =
                ConflictDetail::new(Some(local_version), Some(remote_meta.version.clone()));
            if let Some(conflict_id) = conflicting_blob_id {
                detail = detail.with_conflicting_blob_id(conflict_id);
            }

            let (event, wakers) = self.lock_broker().publish_event(
                Some(id.clone()),
                SyncState::Conflict,
                Some(remote_meta.version.clone()),
                Some(detail),
                ts,
            );
            (remote_meta, event, wakers)
        };
        wake_all(wakers);
        Ok((meta, event))
    }

    /// Closes all active [`SyncEventStream`] watchers so subsequent polls return `None`.
    pub fn close_watchers(&self) {
        let wakers = self.lock_broker().close();
        wake_all(wakers);
    }

    fn read_state_infallible(&self) -> std::sync::RwLockReadGuard<'_, StoreState> {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write_state_infallible(&self) -> std::sync::RwLockWriteGuard<'_, StoreState> {
        self.inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_broker(&self) -> std::sync::MutexGuard<'_, EventBroker> {
        self.inner
            .broker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn check_fault_or_offline(&self, op: &str) -> Result<(), StorageError> {
        let mut state = self.write_state_infallible();
        if let Some(fault) = state.take_fault() {
            return Err(fault);
        }
        if state.offline {
            return Err(StorageError::Offline(format!(
                "cannot execute `{op}` while backend is offline"
            )));
        }
        Ok(())
    }
}

impl StorageBackend for InMemoryBlobStore {
    fn get_blob<'a>(&'a self, id: &'a BlobId) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        Box::pin(async move {
            self.check_fault_or_offline("get_blob")?;
            let state = self.read_state_infallible();
            if state.offline {
                return Err(StorageError::Offline(
                    "cannot execute `get_blob` while backend is offline".to_owned(),
                ));
            }
            let entry = state
                .entries
                .get(id)
                .ok_or_else(|| StorageError::NotFound(id.as_str().to_owned()))?;
            let metadata = entry.metadata(id);
            let stream = match state.read_chunk_size {
                Some(chunk_size) => BlobStream::from_bytes_chunked(&entry.ciphertext, chunk_size),
                None => BlobStream::from_bytes(entry.ciphertext.clone()),
            };
            Ok(BlobObject::new(metadata, stream))
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        id: &'a BlobId,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        Box::pin(async move {
            self.check_fault_or_offline("put_blob_atomic")?;

            // Buffer the entire ciphertext stream before acquiring the write lock so
            // any mid-stream read error leaves the existing store state 100% untouched.
            let ciphertext = stream.collect_all().await?;

            let mut wakers_to_notify = Vec::new();
            let result = {
                let mut state = self.write_state_infallible();
                if state.offline {
                    return Err(StorageError::Offline(
                        "cannot commit `put_blob_atomic` while backend is offline".to_owned(),
                    ));
                }

                let existing_version = state
                    .entries
                    .get(id)
                    .map(|entry| VersionToken::from_revision(entry.revision));

                if let Err(conflict_err) =
                    verify_write_condition(id, existing_version.as_ref(), &condition)
                {
                    if state.auto_sync_events {
                        if existing_version.is_some() {
                            state
                                .blob_sync_states
                                .insert(id.clone(), SyncState::Conflict);
                        }
                        let ts = state.tick_clock();
                        let expected_tok = match condition {
                            WriteCondition::IfMatch(tok) => Some(tok),
                            WriteCondition::Any | WriteCondition::IfNotExists => None,
                        };
                        let detail = ConflictDetail::new(expected_tok, existing_version.clone());
                        let (_, wakers) = self.lock_broker().publish_event(
                            Some(id.clone()),
                            SyncState::Conflict,
                            existing_version,
                            Some(detail),
                            ts,
                        );
                        wakers_to_notify.extend(wakers);
                    }
                    Err(conflict_err)
                } else {
                    let next_revision = state.next_revision_for(id);
                    let ts_syncing = state.tick_clock();
                    let ts_synced = if state.auto_sync_events {
                        state.tick_clock()
                    } else {
                        ts_syncing
                    };

                    let entry = StoredEntry {
                        ciphertext,
                        revision: next_revision,
                        updated_at_ms: ts_synced,
                    };
                    let meta = entry.metadata(id);
                    state.entries.insert(id.clone(), entry);
                    state.blob_sync_states.insert(id.clone(), SyncState::Synced);

                    if state.auto_sync_events {
                        let mut broker = self.lock_broker();
                        let (_, w1) = broker.publish_event(
                            Some(id.clone()),
                            SyncState::Syncing,
                            existing_version,
                            None,
                            ts_syncing,
                        );
                        let (_, w2) = broker.publish_event(
                            Some(id.clone()),
                            SyncState::Synced,
                            Some(meta.version.clone()),
                            None,
                            ts_synced,
                        );
                        wakers_to_notify.extend(w1);
                        wakers_to_notify.extend(w2);
                    }
                    Ok(meta)
                }
            };

            wake_all(wakers_to_notify);
            result
        })
    }

    fn delete_blob<'a>(
        &'a self,
        id: &'a BlobId,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let mut wakers_to_notify = Vec::new();
            let result = {
                let mut state = self.write_state_infallible();
                if let Some(fault) = state.take_fault() {
                    return Err(fault);
                }
                if state.offline {
                    return Err(StorageError::Offline(
                        "cannot execute `delete_blob` while backend is offline".to_owned(),
                    ));
                }
                let Some(existing) = state.entries.get(id) else {
                    return Err(StorageError::NotFound(id.as_str().to_owned()));
                };
                let current_version = VersionToken::from_revision(existing.revision);

                if let Some(expected) = expected_version
                    && expected != &current_version
                {
                    if state.auto_sync_events {
                        state
                            .blob_sync_states
                            .insert(id.clone(), SyncState::Conflict);
                        let ts = state.tick_clock();
                        let detail = ConflictDetail::new(
                            Some(expected.clone()),
                            Some(current_version.clone()),
                        );
                        let (_, wakers) = self.lock_broker().publish_event(
                            Some(id.clone()),
                            SyncState::Conflict,
                            Some(current_version.clone()),
                            Some(detail),
                            ts,
                        );
                        wakers_to_notify.extend(wakers);
                    }
                    Err(StorageError::Conflict {
                        blob_id: id.as_str().to_owned(),
                        expected: Some(expected.as_str().to_owned()),
                        actual: Some(current_version.as_str().to_owned()),
                    })
                } else {
                    let _ = state.entries.remove(id);
                    state.blob_sync_states.remove(id);
                    if state.auto_sync_events {
                        let ts_syncing = state.tick_clock();
                        let ts_synced = state.tick_clock();
                        let mut broker = self.lock_broker();
                        let (_, w1) = broker.publish_event(
                            Some(id.clone()),
                            SyncState::Syncing,
                            Some(current_version),
                            None,
                            ts_syncing,
                        );
                        let (_, w2) = broker.publish_event(
                            Some(id.clone()),
                            SyncState::Synced,
                            None,
                            None,
                            ts_synced,
                        );
                        wakers_to_notify.extend(w1);
                        wakers_to_notify.extend(w2);
                    }
                    Ok(())
                }
            };

            wake_all(wakers_to_notify);
            result
        })
    }

    fn list_blobs(&self) -> BoxFuture<'_, Result<Vec<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            self.check_fault_or_offline("list_blobs")?;
            let state = self.read_state_infallible();
            if state.offline {
                return Err(StorageError::Offline(
                    "cannot execute `list_blobs` while backend is offline".to_owned(),
                ));
            }
            Ok(state
                .entries
                .iter()
                .map(|(id, entry)| entry.metadata(id))
                .collect())
        })
    }

    fn watch_sync_state(&self) -> BoxFuture<'_, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            {
                let mut state = self.write_state_infallible();
                if let Some(fault) = state.take_fault() {
                    return Err(fault);
                }
            }
            let (subscriber_id, next_cursor) = self.lock_broker().subscribe();
            Ok(SyncEventStream::from_stream(BroadcastSyncStream {
                inner: Arc::clone(&self.inner),
                subscriber_id,
                next_cursor,
            }))
        })
    }
}

struct BroadcastSyncStream {
    inner: Arc<MockInner>,
    subscriber_id: u64,
    next_cursor: u64,
}

impl AsyncSyncEventStream for BroadcastSyncStream {
    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<SyncEvent, StorageError>>> {
        let this = self.get_mut();
        let mut broker = this
            .inner
            .broker
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if let Some((oldest_seq, _)) = broker.buffer.front() {
            let oldest = *oldest_seq;
            if this.next_cursor < oldest {
                let skipped = oldest - this.next_cursor;
                this.next_cursor = oldest;
                return Poll::Ready(Some(Err(StorageError::WatchLagged { skipped })));
            }

            if this.next_cursor < broker.next_sequence
                && let Ok(offset) = usize::try_from(this.next_cursor - oldest)
                && let Some((_, event)) = broker.buffer.get(offset)
            {
                let cloned = event.clone();
                this.next_cursor = this.next_cursor.saturating_add(1);
                return Poll::Ready(Some(Ok(cloned)));
            }
        }

        if broker.closed {
            return Poll::Ready(None);
        }

        broker.wakers.insert(this.subscriber_id, cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for BroadcastSyncStream {
    fn drop(&mut self) {
        let mut broker = self
            .inner
            .broker
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = broker.wakers.remove(&self.subscriber_id);
    }
}

fn verify_write_condition(
    id: &BlobId,
    existing_version: Option<&VersionToken>,
    condition: &WriteCondition,
) -> Result<(), StorageError> {
    match (existing_version, condition) {
        (_, WriteCondition::Any) | (None, WriteCondition::IfNotExists) => Ok(()),
        (Some(current), WriteCondition::IfNotExists) => Err(StorageError::Conflict {
            blob_id: id.as_str().to_owned(),
            expected: None,
            actual: Some(current.as_str().to_owned()),
        }),
        (None, WriteCondition::IfMatch(expected)) => Err(StorageError::Conflict {
            blob_id: id.as_str().to_owned(),
            expected: Some(expected.as_str().to_owned()),
            actual: None,
        }),
        (Some(current), WriteCondition::IfMatch(expected)) => {
            if current == expected {
                Ok(())
            } else {
                Err(StorageError::Conflict {
                    blob_id: id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: Some(current.as_str().to_owned()),
                })
            }
        }
    }
}

fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use std::sync::Condvar;
    use std::task::Wake;

    use super::*;

    struct ThreadWaker {
        ready: Mutex<bool>,
        condvar: Condvar,
    }

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let mut ready = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
            *ready = true;
            self.condvar.notify_one();
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let waker_state = Arc::new(ThreadWaker {
            ready: Mutex::new(false),
            condvar: Condvar::new(),
        });
        let waker = Waker::from(Arc::clone(&waker_state));
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);

        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(val) => return val,
                Poll::Pending => {
                    let mut ready = waker_state
                        .ready
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    while !*ready {
                        ready = waker_state
                            .condvar
                            .wait(ready)
                            .unwrap_or_else(PoisonError::into_inner);
                    }
                    *ready = false;
                }
            }
        }
    }

    #[test]
    fn put_get_update_and_delete_blob_round_trip() {
        block_on(async {
            let store = InMemoryBlobStore::new();
            let id = BlobId::new("opaque_blob_001").unwrap();

            let meta_v1 = store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"ciphertext-v1".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();
            assert_eq!(meta_v1.version, VersionToken::from_revision(1));
            assert_eq!(meta_v1.size_bytes, 13);
            assert_eq!(meta_v1.content_type(), "application/octet-stream");

            let obj = store.get_blob(&id).await.unwrap();
            assert_eq!(obj.content_type(), "application/octet-stream");
            let (bytes, fetched) = obj.into_bytes().await.unwrap();
            assert_eq!(bytes, b"ciphertext-v1");
            assert_eq!(fetched, meta_v1);

            let meta_v2 = store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"ciphertext-v2".to_vec()),
                    WriteCondition::IfMatch(meta_v1.version.clone()),
                )
                .await
                .unwrap();
            assert_eq!(meta_v2.version, VersionToken::from_revision(2));

            // Stale version must fail with Conflict
            let conflict = store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"stale-write".to_vec()),
                    WriteCondition::IfMatch(meta_v1.version.clone()),
                )
                .await;
            assert!(matches!(conflict, Err(StorageError::Conflict { .. })));

            assert_eq!(store.list_blobs().await.unwrap().len(), 1);
            store
                .delete_blob(&id, Some(&meta_v2.version))
                .await
                .unwrap();
            assert_eq!(store.list_blobs().await.unwrap(), Vec::new());

            // Recreating after delete increments revision monotonically (no ABA reuse of v1/v2).
            let meta_v3 = store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"recreated".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();
            assert_eq!(meta_v3.version, VersionToken::from_revision(3));
        });
    }

    #[test]
    fn failing_input_stream_preserves_existing_blob_atomically() {
        block_on(async {
            let store = InMemoryBlobStore::new();
            let id = BlobId::new("atomic_blob_01").unwrap();

            let initial = store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"original-ciphertext".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();

            let broken_stream = BlobStream::from_fallible_chunks([
                Ok(b"partial-".to_vec()),
                Err(StorageError::StreamError("broken pipe".to_owned())),
            ]);

            let err = store
                .put_blob_atomic(
                    &id,
                    broken_stream,
                    WriteCondition::IfMatch(initial.version.clone()),
                )
                .await
                .unwrap_err();
            assert_eq!(err, StorageError::StreamError("broken pipe".to_owned()));

            // Original bytes and version must remain completely untouched.
            let (bytes, fetched) = store
                .get_blob(&id)
                .await
                .unwrap()
                .into_bytes()
                .await
                .unwrap();
            assert_eq!(bytes, b"original-ciphertext");
            assert_eq!(fetched, initial);
        });
    }

    #[test]
    fn simulated_conflict_and_offline_events_stream_deterministically() {
        block_on(async {
            let store = InMemoryBlobStore::new();
            let mut watcher = store.watch_sync_state().await.unwrap();
            let id = BlobId::new("doc_blob_01").unwrap();
            let sibling_id = BlobId::new("doc_blob_01_conflict").unwrap();

            let meta_v1 = store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"local-v1".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();

            let e1 = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(e1.blob_id, Some(id.clone()));
            assert_eq!(e1.state, SyncState::Syncing);
            assert_eq!(e1.sequence, 1);

            let e2 = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(e2.blob_id, Some(id.clone()));
            assert_eq!(e2.state, SyncState::Synced);
            assert_eq!(e2.version, Some(meta_v1.version.clone()));
            assert_eq!(e2.sequence, 2);

            let (remote_meta, emitted_conflict) = store
                .simulate_conflict(&id, b"remote-v2".to_vec(), Some(sibling_id.clone()))
                .unwrap();
            assert_eq!(remote_meta.version, VersionToken::from_revision(2));
            assert_eq!(store.blob_sync_state(&id), Some(SyncState::Conflict));

            let e3 = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(e3, emitted_conflict);
            assert_eq!(e3.state, SyncState::Conflict);
            let detail = e3.conflict.unwrap();
            assert_eq!(detail.local_version, Some(meta_v1.version));
            assert_eq!(detail.remote_version, Some(remote_meta.version));
            assert_eq!(detail.conflicting_blob_id, Some(sibling_id));

            // Offline toggle blocks CRUD and emits backend-wide Offline/Synced events.
            let offline_evt = store.set_offline(true);
            assert!(store.is_offline());
            assert_eq!(store.current_sync_state(), SyncState::Offline);
            assert_eq!(watcher.next_event().await.unwrap().unwrap(), offline_evt);
            assert!(matches!(
                store.list_blobs().await,
                Err(StorageError::Offline(_))
            ));

            let online_evt = store.set_offline(false);
            assert!(!store.is_offline());
            assert_eq!(store.current_sync_state(), SyncState::Synced);
            assert_eq!(watcher.next_event().await.unwrap().unwrap(), online_evt);
            assert_eq!(store.list_blobs().await.unwrap().len(), 2);
        });
    }

    #[test]
    fn simulate_conflict_rejects_colliding_conflict_ids_without_mutating_state() {
        block_on(async {
            let store = InMemoryBlobStore::new();
            let id = BlobId::new("target_blob").unwrap();
            let existing_other = BlobId::new("unrelated_existing_blob").unwrap();

            let target_v1 = store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"target-original".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();
            let other_v1 = store
                .put_blob_atomic(
                    &existing_other,
                    BlobStream::from_bytes(b"other-original".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();

            let mut watcher = store.watch_sync_state().await.unwrap();
            let clock_before = store.now_ms();

            // 1. conflicting_blob_id == Some(id) must be rejected with InvalidBlobId.
            let same_id_err = store
                .simulate_conflict(&id, b"remote-overwrite".to_vec(), Some(id.clone()))
                .unwrap_err();
            assert!(matches!(same_id_err, StorageError::InvalidBlobId(_)));

            // 2. conflicting_blob_id matching an existing unrelated blob must fail with Conflict.
            let existing_id_err = store
                .simulate_conflict(
                    &id,
                    b"remote-overwrite".to_vec(),
                    Some(existing_other.clone()),
                )
                .unwrap_err();
            assert_eq!(
                existing_id_err,
                StorageError::Conflict {
                    blob_id: existing_other.as_str().to_owned(),
                    expected: None,
                    actual: Some(other_v1.version.as_str().to_owned()),
                }
            );

            // Neither rejected call may have mutated entries, revisions, clock, sync state, or watchers.
            assert_eq!(store.now_ms(), clock_before);
            assert_eq!(store.blob_sync_state(&id), Some(SyncState::Synced));
            assert_eq!(
                store.blob_sync_state(&existing_other),
                Some(SyncState::Synced)
            );
            assert!(watcher.try_next_event().is_none());

            let (target_bytes, target_meta) = store
                .get_blob(&id)
                .await
                .unwrap()
                .into_bytes()
                .await
                .unwrap();
            assert_eq!(target_bytes, b"target-original");
            assert_eq!(target_meta, target_v1);

            let (other_bytes, other_meta) = store
                .get_blob(&existing_other)
                .await
                .unwrap()
                .into_bytes()
                .await
                .unwrap();
            assert_eq!(other_bytes, b"other-original");
            assert_eq!(other_meta, other_v1);
        });
    }

    #[test]
    fn if_match_failure_on_absent_blob_does_not_insert_phantom_sync_state() {
        block_on(async {
            let store = InMemoryBlobStore::new();
            let mut watcher = store.watch_sync_state().await.unwrap();
            let missing_id = BlobId::new("never_created_blob").unwrap();

            let err = store
                .put_blob_atomic(
                    &missing_id,
                    BlobStream::from_bytes(b"orphan-write".to_vec()),
                    WriteCondition::IfMatch(VersionToken::from_revision(1)),
                )
                .await
                .unwrap_err();
            assert!(err.is_conflict());

            // Conflict event is still emitted for observers, but no phantom entry exists in blob_sync_states.
            let evt = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(evt.blob_id, Some(missing_id.clone()));
            assert_eq!(evt.state, SyncState::Conflict);
            assert_eq!(store.blob_sync_state(&missing_id), None);
            assert!(store.is_empty());
        });
    }
}
