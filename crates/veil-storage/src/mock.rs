//! Deterministic workspace-partitioned in-memory mock storage backend for unit and
//! integration testing.
//!
//! [`InMemoryBlobStore`] implements the full async [`StorageBackend`] contract
//! strictly in memory with:
//! - Strict per-[`WorkspaceId`] blob, revision, sync-state, and event-broker isolation.
//! - Per-client workspace mounting/unmounting (`mount_workspace` / `unmount_workspace`)
//!   without erasing underlying remote workspace blobs, modeling selective workspace sync.
//! - Deterministic monotonic version tokens (`v1`, `v2`, ...) that never reuse revisions
//!   after deletion (preventing ABA concurrency bugs).
//! - Deterministic `BTreeMap` blob ordering and controllable logical clock.
//! - Real `Waker`-driven bounded broadcast channels per workspace for
//!   [`StorageBackend::watch_sync_state`], including multi-subscriber fan-out and
//!   deterministic [`StorageError::WatchLagged`] detection.
//! - Built-in helpers for simulating offline transitions, transient faults, remote
//!   concurrent writes (including into unmounted org workspaces), and conflict scenarios.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, PoisonError, RwLock};

use crate::sync::{WorkspaceEventBroker, wake_all};
use crate::{
    BlobAddress, BlobHydrationState, BlobId, BlobMetadata, BlobObject, BlobStream, BoxFuture,
    ConflictDetail, StorageBackend, StorageError, SyncEvent, SyncEventStream, SyncState,
    VersionToken, WorkspaceId, WriteCondition,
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
    /// Maximum number of sync events buffered per workspace watcher before
    /// [`StorageError::WatchLagged`].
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
    fn metadata(&self, workspace_id: &WorkspaceId, id: &BlobId) -> BlobMetadata {
        BlobMetadata {
            workspace_id: workspace_id.clone(),
            id: id.clone(),
            size_bytes: u64::try_from(self.ciphertext.len()).unwrap_or(u64::MAX),
            version: VersionToken::from_revision(self.revision),
            updated_at_ms: self.updated_at_ms,
            hydration: BlobHydrationState::Hydrated,
        }
    }
}

#[derive(Debug)]
struct WorkspacePartition {
    entries: BTreeMap<BlobId, StoredEntry>,
    revision_high_water: BTreeMap<BlobId, u64>,
    blob_sync_states: BTreeMap<BlobId, SyncState>,
    workspace_sync_state: SyncState,
    broker: WorkspaceEventBroker,
}

impl WorkspacePartition {
    fn new(workspace_id: WorkspaceId, event_capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            revision_high_water: BTreeMap::new(),
            blob_sync_states: BTreeMap::new(),
            workspace_sync_state: SyncState::Synced,
            broker: WorkspaceEventBroker::new(workspace_id, event_capacity),
        }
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
}

#[derive(Debug)]
struct StoreState {
    workspaces: BTreeMap<WorkspaceId, WorkspacePartition>,
    mounted: BTreeSet<WorkspaceId>,
    offline: bool,
    clock_ms: u64,
    clock_step_ms: u64,
    auto_sync_events: bool,
    read_chunk_size: Option<usize>,
    event_capacity: usize,
    fault_queue: VecDeque<StorageError>,
}

impl StoreState {
    fn new(config: &MockConfig) -> Self {
        Self {
            workspaces: BTreeMap::new(),
            mounted: BTreeSet::new(),
            offline: false,
            clock_ms: config.initial_timestamp_ms,
            clock_step_ms: config.clock_step_ms,
            auto_sync_events: config.auto_sync_events,
            read_chunk_size: config.read_chunk_size.map(|size| size.max(1)),
            event_capacity: config.event_capacity.max(1),
            fault_queue: VecDeque::new(),
        }
    }

    fn tick_clock(&mut self) -> u64 {
        self.clock_ms = self.clock_ms.saturating_add(self.clock_step_ms);
        self.clock_ms
    }

    fn take_fault(&mut self) -> Option<StorageError> {
        self.fault_queue.pop_front()
    }

    fn ensure_partition_mut(&mut self, workspace_id: &WorkspaceId) -> &mut WorkspacePartition {
        let cap = self.event_capacity;
        self.workspaces
            .entry(workspace_id.clone())
            .or_insert_with(|| WorkspacePartition::new(workspace_id.clone(), cap))
    }

    fn ensure_mounted(&self, workspace_id: &WorkspaceId) -> Result<(), StorageError> {
        if !self.mounted.contains(workspace_id) {
            return Err(StorageError::WorkspaceNotMounted(
                workspace_id.as_str().to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct MockInner {
    state: RwLock<StoreState>,
}

/// Deterministic, thread-safe workspace-partitioned in-memory blind blob store
/// implementing [`StorageBackend`].
///
/// Cloning [`InMemoryBlobStore`] creates a new handle sharing the exact same underlying
/// state and per-workspace sync-event brokers, allowing test harnesses to pass one handle
/// to the component under test while injecting remote updates, conflicts, faults, or
/// offline transitions from another handle.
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
            }),
        }
    }

    /// Creates a store pre-mounted with the provided [`WorkspaceId`]s.
    #[must_use]
    pub fn with_mounted_workspaces<I>(workspaces: I) -> Self
    where
        I: IntoIterator<Item = WorkspaceId>,
    {
        let store = Self::new();
        for ws in workspaces {
            store.mount_workspace_sync(ws);
        }
        store
    }

    /// Creates a store configured with a specific per-workspace watch broadcast buffer capacity.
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

    /// Synchronously mounts `workspace_id` on this mock client backend (idempotent).
    pub fn mount_workspace_sync(&self, workspace_id: WorkspaceId) {
        let mut state = self.write_state_infallible();
        let offline = state.offline;
        let partition = state.ensure_partition_mut(&workspace_id);
        if offline {
            partition.workspace_sync_state = SyncState::Offline;
        }
        state.mounted.insert(workspace_id);
    }

    /// Synchronously unmounts `workspace_id`, closing its active watchers without deleting
    /// stored remote blobs (idempotent).
    pub fn unmount_workspace_sync(&self, workspace_id: &WorkspaceId) {
        let wakers = {
            let mut state = self.write_state_infallible();
            let event_capacity = state.event_capacity;
            state.mounted.remove(workspace_id);
            state
                .workspaces
                .get_mut(workspace_id)
                .map(|part| {
                    let old_broker = core::mem::replace(
                        &mut part.broker,
                        WorkspaceEventBroker::new(workspace_id.clone(), event_capacity),
                    );
                    old_broker.close_locked()
                })
                .unwrap_or_default()
        };
        wake_all(wakers);
    }

    /// Returns the number of currently stored opaque blobs inside `workspace_id`.
    #[must_use]
    pub fn len(&self, workspace_id: &WorkspaceId) -> usize {
        self.read_state_infallible()
            .workspaces
            .get(workspace_id)
            .map_or(0, |part| part.entries.len())
    }

    /// Returns `true` if `workspace_id` currently stores zero opaque blobs.
    #[must_use]
    pub fn is_empty(&self, workspace_id: &WorkspaceId) -> bool {
        self.len(workspace_id) == 0
    }

    /// Returns the total number of stored opaque blobs across all workspaces (mounted or not).
    #[must_use]
    pub fn total_blobs(&self) -> usize {
        self.read_state_infallible()
            .workspaces
            .values()
            .map(|part| part.entries.len())
            .sum()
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

    /// Returns the most recent workspace-wide normalized [`SyncState`] for `workspace_id`.
    #[must_use]
    pub fn current_sync_state(&self, workspace_id: &WorkspaceId) -> Option<SyncState> {
        self.read_state_infallible()
            .workspaces
            .get(workspace_id)
            .map(|part| part.workspace_sync_state.clone())
    }

    /// Returns the most recent normalized [`SyncState`] recorded for a specific [`BlobAddress`].
    #[must_use]
    pub fn blob_sync_state(&self, address: &BlobAddress) -> Option<SyncState> {
        self.read_state_infallible()
            .workspaces
            .get(&address.workspace_id)
            .and_then(|part| part.blob_sync_states.get(&address.blob_id))
            .cloned()
    }

    /// Toggles simulated offline posture across all mounted workspaces and emits
    /// corresponding workspace-level [`SyncEvent`]s.
    ///
    /// While offline, CRUD operations (`get_blob`, `put_blob_atomic`, `delete_blob`,
    /// `list_blobs`) deterministically fail with [`StorageError::Offline`].
    #[allow(clippy::must_use_candidate)]
    pub fn set_offline(&self, offline: bool) -> Vec<SyncEvent> {
        let new_state = if offline {
            SyncState::Offline
        } else {
            SyncState::Synced
        };

        let (events, wakers) = {
            let mut state = self.write_state_infallible();
            state.offline = offline;
            let ts = state.tick_clock();
            let mounted_ids: Vec<WorkspaceId> = state.mounted.iter().cloned().collect();
            let mut emitted = Vec::with_capacity(mounted_ids.len());
            let mut all_wakers = Vec::new();
            for ws_id in mounted_ids {
                let part = state.ensure_partition_mut(&ws_id);
                part.workspace_sync_state = new_state.clone();
                let (evt, w) = part
                    .broker
                    .publish_locked(None, new_state.clone(), None, None, ts);
                emitted.push(evt);
                all_wakers.extend(w);
            }
            (emitted, all_wakers)
        };
        wake_all(wakers);
        events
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

    /// Injects an arbitrary normalized [`SyncEvent`] into all active watchers of `workspace_id`.
    #[allow(clippy::must_use_candidate)]
    pub fn emit_sync_event(
        &self,
        workspace_id: &WorkspaceId,
        blob_id: Option<BlobId>,
        sync_state: SyncState,
        version: Option<VersionToken>,
    ) -> SyncEvent {
        let (event, wakers) = {
            let mut state = self.write_state_infallible();
            let ts = state.tick_clock();
            let part = state.ensure_partition_mut(workspace_id);
            if let Some(ref id) = blob_id {
                part.blob_sync_states.insert(id.clone(), sync_state.clone());
            } else {
                part.workspace_sync_state = sync_state.clone();
            }
            part.broker
                .publish_locked(blob_id, sync_state, version, None, ts)
        };
        wake_all(wakers);
        event
    }

    /// Injects a structured [`SyncState::Conflict`] event with explicit [`ConflictDetail`].
    #[allow(clippy::must_use_candidate)]
    pub fn emit_conflict_event(&self, address: &BlobAddress, detail: ConflictDetail) -> SyncEvent {
        let version = detail.remote_version.clone();
        let (event, wakers) = {
            let mut state = self.write_state_infallible();
            let ts = state.tick_clock();
            let part = state.ensure_partition_mut(&address.workspace_id);
            part.blob_sync_states
                .insert(address.blob_id.clone(), SyncState::Conflict);
            part.broker.publish_locked(
                Some(address.blob_id.clone()),
                SyncState::Conflict,
                version,
                Some(detail),
                ts,
            )
        };
        wake_all(wakers);
        event
    }

    /// Simulates a remote peer writing a new revision at `address` directly on the remote
    /// backend (works even if `address.workspace_id` is NOT mounted on this client so tests
    /// can verify selective workspace synchronization).
    ///
    /// Emits a `Synced` event only to watchers of `address.workspace_id`.
    pub fn simulate_remote_put(
        &self,
        address: &BlobAddress,
        ciphertext: impl Into<Vec<u8>>,
    ) -> BlobMetadata {
        let bytes = ciphertext.into();
        let (meta, wakers) = {
            let mut state = self.write_state_infallible();
            let ts = state.tick_clock();
            let is_mounted = state.mounted.contains(&address.workspace_id);
            let part = state.ensure_partition_mut(&address.workspace_id);
            let revision = part.next_revision_for(&address.blob_id);
            let entry = StoredEntry {
                ciphertext: bytes,
                revision,
                updated_at_ms: ts,
            };
            let meta = entry.metadata(&address.workspace_id, &address.blob_id);
            part.entries.insert(address.blob_id.clone(), entry);
            part.blob_sync_states
                .insert(address.blob_id.clone(), SyncState::Synced);
            let wakers = if is_mounted {
                let (_, w) = part.broker.publish_locked(
                    Some(address.blob_id.clone()),
                    SyncState::Synced,
                    Some(meta.version.clone()),
                    None,
                    ts,
                );
                w
            } else {
                Vec::new()
            };
            (meta, wakers)
        };
        wake_all(wakers);
        meta
    }

    /// Simulates a remote peer deleting `address` directly on the remote backend.
    pub fn simulate_remote_delete(&self, address: &BlobAddress) -> Result<(), StorageError> {
        let wakers = {
            let mut state = self.write_state_infallible();
            let is_mounted = state.mounted.contains(&address.workspace_id);
            let Some(part) = state.workspaces.get_mut(&address.workspace_id) else {
                return Err(StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                });
            };
            if part.entries.remove(&address.blob_id).is_none() {
                return Err(StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                });
            }
            part.blob_sync_states.remove(&address.blob_id);
            let ts = state.tick_clock();
            if is_mounted {
                let Some(part) = state.workspaces.get(&address.workspace_id) else {
                    return Ok(());
                };
                let (_, w) = part.broker.publish_locked(
                    Some(address.blob_id.clone()),
                    SyncState::Synced,
                    None,
                    None,
                    ts,
                );
                w
            } else {
                Vec::new()
            }
        };
        wake_all(wakers);
        Ok(())
    }

    /// Simulates a concurrent divergent conflict on an existing blob at `address`.
    ///
    /// Advances `address` to a new remote version holding `remote_ciphertext`, optionally
    /// stores the divergent artifact under `conflicting_blob_id` inside the same workspace,
    /// updates the blob's sync state to [`SyncState::Conflict`], and emits a normalized
    /// conflict [`SyncEvent`].
    pub fn simulate_conflict(
        &self,
        address: &BlobAddress,
        remote_ciphertext: impl Into<Vec<u8>>,
        conflicting_blob_id: Option<BlobId>,
    ) -> Result<(BlobMetadata, SyncEvent), StorageError> {
        let remote_bytes = remote_ciphertext.into();
        let (meta, event, wakers) = {
            let mut state = self.write_state_infallible();
            let Some(part) = state.workspaces.get(&address.workspace_id) else {
                return Err(StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                });
            };
            let local_entry = part.entries.get(&address.blob_id).cloned().ok_or_else(|| {
                StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                }
            })?;

            if let Some(ref conflict_id) = conflicting_blob_id {
                if conflict_id == &address.blob_id {
                    return Err(StorageError::InvalidBlobId(format!(
                        "{} (conflicting_blob_id must differ from target blob id)",
                        conflict_id.as_str()
                    )));
                }
                if let Some(existing_conflict) = part.entries.get(conflict_id) {
                    return Err(StorageError::Conflict {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: conflict_id.as_str().to_owned(),
                        expected: None,
                        actual: Some(
                            VersionToken::from_revision(existing_conflict.revision).into_inner(),
                        ),
                    });
                }
            }

            let local_version = VersionToken::from_revision(local_entry.revision);
            let ts = state.tick_clock();
            let part = state.ensure_partition_mut(&address.workspace_id);
            let remote_revision = part.next_revision_for(&address.blob_id);
            let remote_entry = StoredEntry {
                ciphertext: remote_bytes,
                revision: remote_revision,
                updated_at_ms: ts,
            };
            let remote_meta = remote_entry.metadata(&address.workspace_id, &address.blob_id);
            part.entries.insert(address.blob_id.clone(), remote_entry);

            if let Some(ref conflict_id) = conflicting_blob_id {
                let conflict_rev = part.next_revision_for(conflict_id);
                part.entries.insert(
                    conflict_id.clone(),
                    StoredEntry {
                        ciphertext: local_entry.ciphertext,
                        revision: conflict_rev,
                        updated_at_ms: ts,
                    },
                );
                part.blob_sync_states
                    .insert(conflict_id.clone(), SyncState::Conflict);
            }

            part.blob_sync_states
                .insert(address.blob_id.clone(), SyncState::Conflict);

            let mut detail =
                ConflictDetail::new(Some(local_version), Some(remote_meta.version.clone()));
            if let Some(conflict_id) = conflicting_blob_id {
                detail = detail.with_conflicting_blob_id(conflict_id);
            }

            let (event, wakers) = part.broker.publish_locked(
                Some(address.blob_id.clone()),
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

    /// Closes all active [`SyncEventStream`] watchers for `workspace_id`.
    pub fn close_workspace_watchers(&self, workspace_id: &WorkspaceId) {
        let wakers = {
            let state = self.read_state_infallible();
            state
                .workspaces
                .get(workspace_id)
                .map(|part| part.broker.close_locked())
                .unwrap_or_default()
        };
        wake_all(wakers);
    }

    /// Closes all active [`SyncEventStream`] watchers across every workspace.
    pub fn close_watchers(&self) {
        let wakers = {
            let state = self.read_state_infallible();
            let mut all = Vec::new();
            for part in state.workspaces.values() {
                all.extend(part.broker.close_locked());
            }
            all
        };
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
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let mut state = self.write_state_infallible();
            if let Some(fault) = state.take_fault() {
                return Err(fault);
            }
            let offline = state.offline;
            let part = state.ensure_partition_mut(workspace_id);
            if offline {
                part.workspace_sync_state = SyncState::Offline;
            }
            state.mounted.insert(workspace_id.clone());
            Ok(())
        })
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let wakers = {
                let mut state = self.write_state_infallible();
                if let Some(fault) = state.take_fault() {
                    return Err(fault);
                }
                let event_capacity = state.event_capacity;
                state.mounted.remove(workspace_id);
                state
                    .workspaces
                    .get_mut(workspace_id)
                    .map(|part| {
                        let old_broker = core::mem::replace(
                            &mut part.broker,
                            WorkspaceEventBroker::new(workspace_id.clone(), event_capacity),
                        );
                        old_broker.close_locked()
                    })
                    .unwrap_or_default()
            };
            wake_all(wakers);
            Ok(())
        })
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<WorkspaceId>, StorageError>> {
        Box::pin(async move {
            let state = self.read_state_infallible();
            Ok(state.mounted.iter().cloned().collect())
        })
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        Box::pin(async move {
            let state = self.read_state_infallible();
            Ok(state.mounted.contains(workspace_id))
        })
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        Box::pin(async move {
            self.check_fault_or_offline("get_blob")?;
            let state = self.read_state_infallible();
            if state.offline {
                return Err(StorageError::Offline(
                    "cannot execute `get_blob` while backend is offline".to_owned(),
                ));
            }
            state.ensure_mounted(&address.workspace_id)?;
            let entry = state
                .workspaces
                .get(&address.workspace_id)
                .and_then(|part| part.entries.get(&address.blob_id))
                .ok_or_else(|| StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                })?;
            let metadata = entry.metadata(&address.workspace_id, &address.blob_id);
            let stream = match state.read_chunk_size {
                Some(chunk_size) => BlobStream::from_bytes_chunked(&entry.ciphertext, chunk_size),
                None => BlobStream::from_bytes(entry.ciphertext.clone()),
            };
            Ok(BlobObject::new(metadata, stream))
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        Box::pin(async move {
            self.check_fault_or_offline("put_blob_atomic")?;
            {
                let state = self.read_state_infallible();
                state.ensure_mounted(&address.workspace_id)?;
            }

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
                state.ensure_mounted(&address.workspace_id)?;

                let auto_sync_events = state.auto_sync_events;
                let existing_version = state
                    .workspaces
                    .get(&address.workspace_id)
                    .and_then(|part| part.entries.get(&address.blob_id))
                    .map(|entry| VersionToken::from_revision(entry.revision));

                if let Err(conflict_err) =
                    verify_write_condition(address, existing_version.as_ref(), &condition)
                {
                    if auto_sync_events {
                        let ts = state.tick_clock();
                        let part = state.ensure_partition_mut(&address.workspace_id);
                        if existing_version.is_some() {
                            part.blob_sync_states
                                .insert(address.blob_id.clone(), SyncState::Conflict);
                        }
                        let expected_tok = match condition {
                            WriteCondition::IfMatch(tok) => Some(tok),
                            WriteCondition::Any | WriteCondition::IfNotExists => None,
                        };
                        let detail = ConflictDetail::new(expected_tok, existing_version.clone());
                        let (_, wakers) = part.broker.publish_locked(
                            Some(address.blob_id.clone()),
                            SyncState::Conflict,
                            existing_version,
                            Some(detail),
                            ts,
                        );
                        wakers_to_notify.extend(wakers);
                    }
                    Err(conflict_err)
                } else {
                    let ts_syncing = state.tick_clock();
                    let ts_synced = if auto_sync_events {
                        state.tick_clock()
                    } else {
                        ts_syncing
                    };

                    let part = state.ensure_partition_mut(&address.workspace_id);
                    let next_revision = part.next_revision_for(&address.blob_id);
                    let entry = StoredEntry {
                        ciphertext,
                        revision: next_revision,
                        updated_at_ms: ts_synced,
                    };
                    let meta = entry.metadata(&address.workspace_id, &address.blob_id);
                    part.entries.insert(address.blob_id.clone(), entry);
                    part.blob_sync_states
                        .insert(address.blob_id.clone(), SyncState::Synced);

                    if auto_sync_events {
                        let (_, w1) = part.broker.publish_locked(
                            Some(address.blob_id.clone()),
                            SyncState::Syncing,
                            existing_version,
                            None,
                            ts_syncing,
                        );
                        let (_, w2) = part.broker.publish_locked(
                            Some(address.blob_id.clone()),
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
        address: &'a BlobAddress,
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
                state.ensure_mounted(&address.workspace_id)?;

                let auto_sync_events = state.auto_sync_events;
                let current_version = state
                    .workspaces
                    .get(&address.workspace_id)
                    .and_then(|part| part.entries.get(&address.blob_id))
                    .map(|existing| VersionToken::from_revision(existing.revision))
                    .ok_or_else(|| StorageError::NotFound {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                    })?;

                if let Some(expected) = expected_version
                    && expected != &current_version
                {
                    if auto_sync_events {
                        let ts = state.tick_clock();
                        let part = state.ensure_partition_mut(&address.workspace_id);
                        part.blob_sync_states
                            .insert(address.blob_id.clone(), SyncState::Conflict);
                        let detail = ConflictDetail::new(
                            Some(expected.clone()),
                            Some(current_version.clone()),
                        );
                        let (_, wakers) = part.broker.publish_locked(
                            Some(address.blob_id.clone()),
                            SyncState::Conflict,
                            Some(current_version.clone()),
                            Some(detail),
                            ts,
                        );
                        wakers_to_notify.extend(wakers);
                    }
                    Err(StorageError::Conflict {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                        expected: Some(expected.as_str().to_owned()),
                        actual: Some(current_version.as_str().to_owned()),
                    })
                } else {
                    let ts_syncing = if auto_sync_events {
                        state.tick_clock()
                    } else {
                        0
                    };
                    let ts_synced = if auto_sync_events {
                        state.tick_clock()
                    } else {
                        0
                    };
                    let part = state.ensure_partition_mut(&address.workspace_id);
                    let _ = part.entries.remove(&address.blob_id);
                    part.blob_sync_states.remove(&address.blob_id);
                    if auto_sync_events {
                        let (_, w1) = part.broker.publish_locked(
                            Some(address.blob_id.clone()),
                            SyncState::Syncing,
                            Some(current_version),
                            None,
                            ts_syncing,
                        );
                        let (_, w2) = part.broker.publish_locked(
                            Some(address.blob_id.clone()),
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

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            self.check_fault_or_offline("list_blobs")?;
            let state = self.read_state_infallible();
            if state.offline {
                return Err(StorageError::Offline(
                    "cannot execute `list_blobs` while backend is offline".to_owned(),
                ));
            }
            state.ensure_mounted(workspace_id)?;
            Ok(state
                .workspaces
                .get(workspace_id)
                .map_or_else(Vec::new, |part| {
                    part.entries
                        .iter()
                        .map(|(id, entry)| entry.metadata(workspace_id, id))
                        .collect()
                }))
        })
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            let mut state = self.write_state_infallible();
            if let Some(fault) = state.take_fault() {
                return Err(fault);
            }
            state.ensure_mounted(workspace_id)?;
            let part = state.ensure_partition_mut(workspace_id);
            Ok(part.broker.subscribe())
        })
    }
}

pub(crate) fn verify_write_condition(
    address: &BlobAddress,
    existing_version: Option<&VersionToken>,
    condition: &WriteCondition,
) -> Result<(), StorageError> {
    match (existing_version, condition) {
        (_, WriteCondition::Any) | (None, WriteCondition::IfNotExists) => Ok(()),
        (Some(current), WriteCondition::IfNotExists) => Err(StorageError::Conflict {
            workspace_id: address.workspace_id.as_str().to_owned(),
            blob_id: address.blob_id.as_str().to_owned(),
            expected: None,
            actual: Some(current.as_str().to_owned()),
        }),
        (None, WriteCondition::IfMatch(expected)) => Err(StorageError::Conflict {
            workspace_id: address.workspace_id.as_str().to_owned(),
            blob_id: address.blob_id.as_str().to_owned(),
            expected: Some(expected.as_str().to_owned()),
            actual: None,
        }),
        (Some(current), WriteCondition::IfMatch(expected)) => {
            if current == expected {
                Ok(())
            } else {
                Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: Some(current.as_str().to_owned()),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use std::sync::{Condvar, Mutex};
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
            let ws = WorkspaceId::random();
            let store = InMemoryBlobStore::with_mounted_workspaces([ws.clone()]);
            let id = BlobId::new("opaque_blob_001").unwrap();
            let addr = BlobAddress::new(ws.clone(), id);

            let meta_v1 = store
                .put_blob_atomic(
                    &addr,
                    BlobStream::from_bytes(b"ciphertext-v1".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();
            assert_eq!(meta_v1.workspace_id, ws);
            assert_eq!(meta_v1.version, VersionToken::from_revision(1));
            assert_eq!(meta_v1.size_bytes, 13);
            assert_eq!(meta_v1.content_type(), "application/octet-stream");

            let obj = store.get_blob(&addr).await.unwrap();
            assert_eq!(obj.content_type(), "application/octet-stream");
            let (bytes, fetched) = obj.into_bytes().await.unwrap();
            assert_eq!(bytes, b"ciphertext-v1");
            assert_eq!(fetched, meta_v1);

            let meta_v2 = store
                .put_blob_atomic(
                    &addr,
                    BlobStream::from_bytes(b"ciphertext-v2".to_vec()),
                    WriteCondition::IfMatch(meta_v1.version.clone()),
                )
                .await
                .unwrap();
            assert_eq!(meta_v2.version, VersionToken::from_revision(2));

            // Stale version must fail with Conflict
            let conflict = store
                .put_blob_atomic(
                    &addr,
                    BlobStream::from_bytes(b"stale-write".to_vec()),
                    WriteCondition::IfMatch(meta_v1.version.clone()),
                )
                .await;
            assert!(matches!(conflict, Err(StorageError::Conflict { .. })));

            assert_eq!(store.list_blobs(&ws).await.unwrap().len(), 1);
            store
                .delete_blob(&addr, Some(&meta_v2.version))
                .await
                .unwrap();
            assert_eq!(store.list_blobs(&ws).await.unwrap(), Vec::new());

            // Recreating after delete increments revision monotonically (no ABA reuse of v1/v2).
            let meta_v3 = store
                .put_blob_atomic(
                    &addr,
                    BlobStream::from_bytes(b"recreated".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();
            assert_eq!(meta_v3.version, VersionToken::from_revision(3));
        });
    }

    #[test]
    fn workspace_mount_unmount_and_strict_cross_workspace_isolation() {
        block_on(async {
            let ws_a = WorkspaceId::random();
            let ws_b = WorkspaceId::random();
            let ws_unmounted = WorkspaceId::random();
            let shared_blob_id = BlobId::new("blob_same_id").unwrap();

            let addr_a = BlobAddress::new(ws_a.clone(), shared_blob_id.clone());
            let addr_b = BlobAddress::new(ws_b.clone(), shared_blob_id.clone());
            let addr_unmounted = BlobAddress::new(ws_unmounted.clone(), shared_blob_id);

            let store = InMemoryBlobStore::new();
            // Remote org already has blobs in ws_unmounted, which this client never mounts.
            store.simulate_remote_put(&addr_unmounted, b"org-other-ws-ciphertext".to_vec());

            // Accessing unmounted workspaces fails with WorkspaceNotMounted.
            assert!(matches!(
                store.list_blobs(&ws_unmounted).await,
                Err(StorageError::WorkspaceNotMounted(_))
            ));
            assert!(matches!(
                store.get_blob(&addr_unmounted).await,
                Err(StorageError::WorkspaceNotMounted(_))
            ));
            assert!(matches!(
                store.watch_sync_state(&ws_unmounted).await,
                Err(StorageError::WorkspaceNotMounted(_))
            ));

            // Mount only ws_a and ws_b.
            store.mount_workspace(&ws_a).await.unwrap();
            store.mount_workspace(&ws_b).await.unwrap();
            assert!(store.is_workspace_mounted(&ws_a).await.unwrap());
            assert!(!store.is_workspace_mounted(&ws_unmounted).await.unwrap());
            assert_eq!(store.mounted_workspaces().await.unwrap().len(), 2);

            let mut watch_a = store.watch_sync_state(&ws_a).await.unwrap();
            let mut watch_b = store.watch_sync_state(&ws_b).await.unwrap();

            store
                .put_blob_atomic(
                    &addr_a,
                    BlobStream::from_bytes(b"ws-a-secret".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();

            // Workspace A receives events; Workspace B sees ZERO blobs and ZERO events.
            assert_eq!(
                watch_a.next_event().await.unwrap().unwrap().workspace_id,
                ws_a
            );
            assert_eq!(
                watch_a.next_event().await.unwrap().unwrap().workspace_id,
                ws_a
            );
            assert!(watch_b.try_next_event().is_none());
            assert_eq!(store.list_blobs(&ws_b).await.unwrap(), Vec::new());

            // Same BlobId can independently exist in Workspace B with different bytes & revision.
            store
                .put_blob_atomic(
                    &addr_b,
                    BlobStream::from_bytes(b"ws-b-secret".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();
            let (bytes_a, _) = store
                .get_blob(&addr_a)
                .await
                .unwrap()
                .into_bytes()
                .await
                .unwrap();
            let (bytes_b, _) = store
                .get_blob(&addr_b)
                .await
                .unwrap()
                .into_bytes()
                .await
                .unwrap();
            assert_eq!(bytes_a, b"ws-a-secret");
            assert_eq!(bytes_b, b"ws-b-secret");

            // Unmounting ws_a closes watch_a cleanly without erasing persisted blobs.
            store.unmount_workspace(&ws_a).await.unwrap();
            assert!(!store.is_workspace_mounted(&ws_a).await.unwrap());
            assert!(watch_a.next_event().await.is_none());
            assert!(matches!(
                store.get_blob(&addr_a).await,
                Err(StorageError::WorkspaceNotMounted(_))
            ));

            // Re-mounting ws_a restores access to its persisted blob.
            store.mount_workspace(&ws_a).await.unwrap();
            let (restored, _) = store
                .get_blob(&addr_a)
                .await
                .unwrap()
                .into_bytes()
                .await
                .unwrap();
            assert_eq!(restored, b"ws-a-secret");
        });
    }

    #[test]
    fn failing_input_stream_preserves_existing_blob_atomically() {
        block_on(async {
            let ws = WorkspaceId::random();
            let store = InMemoryBlobStore::with_mounted_workspaces([ws.clone()]);
            let addr = BlobAddress::new(ws, BlobId::new("atomic_blob_01").unwrap());

            let initial = store
                .put_blob_atomic(
                    &addr,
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
                    &addr,
                    broken_stream,
                    WriteCondition::IfMatch(initial.version.clone()),
                )
                .await
                .unwrap_err();
            assert_eq!(err, StorageError::StreamError("broken pipe".to_owned()));

            // Original bytes and version must remain completely untouched.
            let (bytes, fetched) = store
                .get_blob(&addr)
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
            let ws = WorkspaceId::random();
            let store = InMemoryBlobStore::with_mounted_workspaces([ws.clone()]);
            let mut watcher = store.watch_sync_state(&ws).await.unwrap();
            let id = BlobId::new("doc_blob_01").unwrap();
            let sibling_id = BlobId::new("doc_blob_01_conflict-20261203").unwrap();
            let addr = BlobAddress::new(ws.clone(), id.clone());

            let meta_v1 = store
                .put_blob_atomic(
                    &addr,
                    BlobStream::from_bytes(b"local-v1".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();

            let e1 = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(e1.workspace_id, ws);
            assert_eq!(e1.blob_id, Some(id.clone()));
            assert_eq!(e1.state, SyncState::Syncing);
            assert_eq!(e1.sequence, 1);

            let e2 = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(e2.blob_id, Some(id.clone()));
            assert_eq!(e2.state, SyncState::Synced);
            assert_eq!(e2.version, Some(meta_v1.version.clone()));
            assert_eq!(e2.sequence, 2);

            let (remote_meta, emitted_conflict) = store
                .simulate_conflict(&addr, b"remote-v2".to_vec(), Some(sibling_id.clone()))
                .unwrap();
            assert_eq!(remote_meta.version, VersionToken::from_revision(2));
            assert_eq!(store.blob_sync_state(&addr), Some(SyncState::Conflict));

            let e3 = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(e3, emitted_conflict);
            assert_eq!(e3.state, SyncState::Conflict);
            let detail = e3.conflict.unwrap();
            assert_eq!(detail.local_version, Some(meta_v1.version));
            assert_eq!(detail.remote_version, Some(remote_meta.version));
            assert_eq!(detail.conflicting_blob_id, Some(sibling_id));

            // Offline toggle blocks CRUD and emits workspace-scoped Offline/Synced events.
            let offline_evts = store.set_offline(true);
            assert_eq!(offline_evts.len(), 1);
            assert!(store.is_offline());
            assert_eq!(store.current_sync_state(&ws), Some(SyncState::Offline));
            assert_eq!(
                watcher.next_event().await.unwrap().unwrap(),
                offline_evts[0]
            );
            assert!(matches!(
                store.list_blobs(&ws).await,
                Err(StorageError::Offline(_))
            ));

            let online_evts = store.set_offline(false);
            assert_eq!(online_evts.len(), 1);
            assert!(!store.is_offline());
            assert_eq!(store.current_sync_state(&ws), Some(SyncState::Synced));
            assert_eq!(watcher.next_event().await.unwrap().unwrap(), online_evts[0]);
            assert_eq!(store.list_blobs(&ws).await.unwrap().len(), 2);
        });
    }

    #[test]
    fn simulate_conflict_rejects_colliding_conflict_ids_without_mutating_state() {
        block_on(async {
            let ws = WorkspaceId::random();
            let store = InMemoryBlobStore::with_mounted_workspaces([ws.clone()]);
            let id = BlobId::new("target_blob").unwrap();
            let existing_other = BlobId::new("unrelated_existing_blob").unwrap();
            let target_addr = BlobAddress::new(ws.clone(), id.clone());
            let other_addr = BlobAddress::new(ws.clone(), existing_other.clone());

            let target_v1 = store
                .put_blob_atomic(
                    &target_addr,
                    BlobStream::from_bytes(b"target-original".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();
            let other_v1 = store
                .put_blob_atomic(
                    &other_addr,
                    BlobStream::from_bytes(b"other-original".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();

            let mut watcher = store.watch_sync_state(&ws).await.unwrap();
            let clock_before = store.now_ms();

            let same_id_err = store
                .simulate_conflict(&target_addr, b"remote-overwrite".to_vec(), Some(id.clone()))
                .unwrap_err();
            assert!(matches!(same_id_err, StorageError::InvalidBlobId(_)));

            let existing_id_err = store
                .simulate_conflict(
                    &target_addr,
                    b"remote-overwrite".to_vec(),
                    Some(existing_other.clone()),
                )
                .unwrap_err();
            assert_eq!(
                existing_id_err,
                StorageError::Conflict {
                    workspace_id: ws.as_str().to_owned(),
                    blob_id: existing_other.as_str().to_owned(),
                    expected: None,
                    actual: Some(other_v1.version.as_str().to_owned()),
                }
            );

            assert_eq!(store.now_ms(), clock_before);
            assert_eq!(store.blob_sync_state(&target_addr), Some(SyncState::Synced));
            assert_eq!(store.blob_sync_state(&other_addr), Some(SyncState::Synced));
            assert!(watcher.try_next_event().is_none());

            let (target_bytes, target_meta) = store
                .get_blob(&target_addr)
                .await
                .unwrap()
                .into_bytes()
                .await
                .unwrap();
            assert_eq!(target_bytes, b"target-original");
            assert_eq!(target_meta, target_v1);

            let (other_bytes, other_meta) = store
                .get_blob(&other_addr)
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
            let ws = WorkspaceId::random();
            let store = InMemoryBlobStore::with_mounted_workspaces([ws.clone()]);
            let mut watcher = store.watch_sync_state(&ws).await.unwrap();
            let missing_id = BlobId::new("never_created_blob").unwrap();
            let missing_addr = BlobAddress::new(ws.clone(), missing_id.clone());

            let err = store
                .put_blob_atomic(
                    &missing_addr,
                    BlobStream::from_bytes(b"orphan-write".to_vec()),
                    WriteCondition::IfMatch(VersionToken::from_revision(1)),
                )
                .await
                .unwrap_err();
            assert!(err.is_conflict());

            let evt = watcher.next_event().await.unwrap().unwrap();
            assert_eq!(evt.workspace_id, ws);
            assert_eq!(evt.blob_id, Some(missing_id));
            assert_eq!(evt.state, SyncState::Conflict);
            assert_eq!(store.blob_sync_state(&missing_addr), None);
            assert!(store.is_empty(&ws));
        });
    }

    #[test]
    fn unpolled_pre_unmount_watcher_never_resurrects_after_remount() {
        block_on(async {
            let ws = WorkspaceId::random();
            let store = InMemoryBlobStore::with_mounted_workspaces([ws.clone()]);
            let mut old_watcher = store.watch_sync_state(&ws).await.unwrap();

            // Unmount and immediately remount WITHOUT polling `old_watcher` in between.
            store.unmount_workspace(&ws).await.unwrap();
            store.mount_workspace(&ws).await.unwrap();

            let mut new_watcher = store.watch_sync_state(&ws).await.unwrap();
            let addr = BlobAddress::new(ws.clone(), BlobId::new("post_remount_blob").unwrap());
            store
                .put_blob_atomic(
                    &addr,
                    BlobStream::from_bytes(b"post-remount".to_vec()),
                    WriteCondition::IfNotExists,
                )
                .await
                .unwrap();

            // Pre-unmount watcher must still observe clean EOF (`None`), while post-remount receives events.
            assert!(old_watcher.next_event().await.is_none());
            assert_eq!(
                new_watcher.next_event().await.unwrap().unwrap().state,
                SyncState::Syncing
            );
            assert_eq!(
                new_watcher.next_event().await.unwrap().unwrap().state,
                SyncState::Synced
            );
        });
    }
}
