//! Normalized storage synchronization states, conflict metadata, and async watch streams.
//!
//! Every storage driver (Nextcloud, S3, `OneDrive`, Google Drive, and the
//! deterministic in-memory mock) translates provider-specific notifications into
//! this normalized [`SyncState`] / [`SyncEvent`] model scoped by [`WorkspaceId`]
//! so `veil-core` and client UIs never depend on vendor-specific sync semantics (HLR §2, §4).

use core::fmt;
use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use crate::{BlobAddress, BlobId, StorageError, VersionToken, WorkspaceId};

/// High-level normalized synchronization posture reported by a storage backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    /// Local and remote opaque blobs are in agreement.
    Synced,
    /// Transfer or reconciliation is currently in flight.
    Syncing,
    /// Concurrent divergent versions require conflict resolution.
    Conflict,
    /// Storage backend is unreachable; operating in offline mode.
    Offline,
    /// Transient or unrecoverable driver error.
    Error(String),
}

impl SyncState {
    /// Returns `true` if the state is [`Self::Synced`].
    #[must_use]
    pub const fn is_synced(&self) -> bool {
        matches!(self, Self::Synced)
    }

    /// Returns `true` if the state is [`Self::Syncing`].
    #[must_use]
    pub const fn is_syncing(&self) -> bool {
        matches!(self, Self::Syncing)
    }

    /// Returns `true` if the state is [`Self::Conflict`].
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict)
    }

    /// Returns `true` if the state is [`Self::Offline`].
    #[must_use]
    pub const fn is_offline(&self) -> bool {
        matches!(self, Self::Offline)
    }

    /// Returns `true` if the state is [`Self::Error`].
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self, Self::Error(_))
    }
}

impl fmt::Display for SyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Synced => f.write_str("synced"),
            Self::Syncing => f.write_str("syncing"),
            Self::Conflict => f.write_str("conflict"),
            Self::Offline => f.write_str("offline"),
            Self::Error(detail) => write!(f, "error: {detail}"),
        }
    }
}

/// Structured details attached to a [`SyncState::Conflict`] event.
///
/// All identifiers remain strictly opaque: conflict siblings (such as Nextcloud
/// conflict copies) are referenced exclusively by opaque [`BlobId`] and
/// [`VersionToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictDetail {
    /// Expected or local version token involved in the conflict, if known.
    pub local_version: Option<VersionToken>,
    /// Divergent remote or current backend version token, if known.
    pub remote_version: Option<VersionToken>,
    /// Optional opaque blob ID for a backend-materialized conflict artifact.
    pub conflicting_blob_id: Option<BlobId>,
}

impl ConflictDetail {
    /// Creates a new [`ConflictDetail`] describing a divergence between versions.
    #[must_use]
    pub const fn new(
        local_version: Option<VersionToken>,
        remote_version: Option<VersionToken>,
    ) -> Self {
        Self {
            local_version,
            remote_version,
            conflicting_blob_id: None,
        }
    }

    /// Attaches an opaque [`BlobId`] pointing to a materialized conflict artifact.
    #[must_use]
    pub fn with_conflicting_blob_id(mut self, blob_id: BlobId) -> Self {
        self.conflicting_blob_id = Some(blob_id);
        self
    }
}

/// Normalized event emitted by [`crate::StorageBackend::watch_sync_state`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncEvent {
    /// Opaque workspace partition this event belongs to.
    pub workspace_id: WorkspaceId,
    /// Opaque blob affected by this transition, or `None` for workspace-wide
    /// posture changes (for example, transitioning the workspace to `Offline`).
    pub blob_id: Option<BlobId>,
    /// Normalized synchronization state observed by the driver.
    pub state: SyncState,
    /// Latest known optimistic concurrency version token associated with this event.
    pub version: Option<VersionToken>,
    /// Structured divergence metadata populated when `state` is [`SyncState::Conflict`].
    pub conflict: Option<ConflictDetail>,
    /// Strictly monotonic per-workspace sequence number assigned by the storage driver.
    pub sequence: u64,
    /// UTC observation timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
}

impl SyncEvent {
    /// Creates a blob-scoped synchronization event within `workspace_id`.
    #[must_use]
    pub const fn for_blob(
        workspace_id: WorkspaceId,
        blob_id: BlobId,
        state: SyncState,
        sequence: u64,
        timestamp_ms: u64,
    ) -> Self {
        Self {
            workspace_id,
            blob_id: Some(blob_id),
            state,
            version: None,
            conflict: None,
            sequence,
            timestamp_ms,
        }
    }

    /// Creates a workspace-wide synchronization posture event (not tied to a single blob).
    #[must_use]
    pub const fn for_workspace(
        workspace_id: WorkspaceId,
        state: SyncState,
        sequence: u64,
        timestamp_ms: u64,
    ) -> Self {
        Self {
            workspace_id,
            blob_id: None,
            state,
            version: None,
            conflict: None,
            sequence,
            timestamp_ms,
        }
    }

    /// Returns the scoped [`BlobAddress`] if this event targets a specific blob.
    #[must_use]
    pub fn address(&self) -> Option<BlobAddress> {
        self.blob_id
            .as_ref()
            .map(|blob_id| BlobAddress::new(self.workspace_id.clone(), blob_id.clone()))
    }

    /// Attaches a backend version token to this event.
    #[must_use]
    pub fn with_version(mut self, version: VersionToken) -> Self {
        self.version = Some(version);
        self
    }

    /// Attaches structured conflict details to this event.
    #[must_use]
    pub fn with_conflict(mut self, conflict: ConflictDetail) -> Self {
        self.conflict = Some(conflict);
        self
    }
}

/// Asynchronous stream of normalized [`SyncEvent`] notifications emitted by a storage driver.
pub trait AsyncSyncEventStream: Send {
    /// Polls for the next normalized sync event or watch error (such as [`StorageError::WatchLagged`]).
    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<SyncEvent, StorageError>>>;
}

/// Boxed, `Send` async stream of normalized synchronization state transitions.
pub struct SyncEventStream {
    inner: Pin<Box<dyn AsyncSyncEventStream + 'static>>,
}

impl SyncEventStream {
    /// Wraps any [`AsyncSyncEventStream`] driver implementation.
    #[must_use]
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncSyncEventStream + 'static,
    {
        Self {
            inner: Box::pin(stream),
        }
    }

    /// Polls for the next sync event using an explicit task [`Context`].
    pub fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<SyncEvent, StorageError>>> {
        self.inner.as_mut().poll_next_event(cx)
    }

    /// Awaits the next sync event, returning `None` when the watcher closes cleanly.
    pub async fn next_event(&mut self) -> Option<Result<SyncEvent, StorageError>> {
        poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    /// Performs a single non-blocking poll for an already-queued sync event.
    ///
    /// Returns `None` if no event is immediately ready or if the stream has closed.
    pub fn try_next_event(&mut self) -> Option<Result<SyncEvent, StorageError>> {
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(self).poll_next(&mut cx) {
            Poll::Ready(item) => item,
            Poll::Pending => None,
        }
    }
}

impl fmt::Debug for SyncEventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncEventStream").finish_non_exhaustive()
    }
}

/// Reusable, runtime-agnostic bounded broadcast channel shared by storage drivers
/// (`InMemoryBlobStore`, `NextcloudSyncBackend`, etc.) for per-workspace sync watchers.
#[derive(Debug)]
pub(crate) struct WorkspaceEventBroker {
    workspace_id: WorkspaceId,
    inner: Arc<Mutex<BrokerState>>,
}

#[derive(Debug)]
struct BrokerState {
    capacity: usize,
    next_sequence: u64,
    next_subscriber_id: u64,
    active_subscribers: usize,
    closed: bool,
    buffer: VecDeque<(u64, SyncEvent)>,
    wakers: BTreeMap<u64, Waker>,
}

impl WorkspaceEventBroker {
    pub(crate) fn new(workspace_id: WorkspaceId, capacity: usize) -> Self {
        Self {
            workspace_id,
            inner: Arc::new(Mutex::new(BrokerState {
                capacity: capacity.max(1),
                next_sequence: 1,
                next_subscriber_id: 1,
                active_subscribers: 0,
                closed: false,
                buffer: VecDeque::new(),
                wakers: BTreeMap::new(),
            })),
        }
    }

    /// Returns `true` if at least one live [`SyncEventStream`] subscriber is attached.
    pub(crate) fn has_subscribers(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.active_subscribers > 0
    }

    /// Publishes an event into the ring buffer and returns `(event, wakers)` so the caller
    /// can wake subscribers after releasing any outer locks.
    pub(crate) fn publish_locked(
        &self,
        blob_id: Option<BlobId>,
        state: SyncState,
        version: Option<VersionToken>,
        conflict: Option<ConflictDetail>,
        timestamp_ms: u64,
    ) -> (SyncEvent, Vec<Waker>) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let sequence = guard.next_sequence;
        guard.next_sequence = guard.next_sequence.saturating_add(1);

        let event = SyncEvent {
            workspace_id: self.workspace_id.clone(),
            blob_id,
            state,
            version,
            conflict,
            sequence,
            timestamp_ms,
        };

        guard.buffer.push_back((sequence, event.clone()));
        while guard.buffer.len() > guard.capacity {
            let _ = guard.buffer.pop_front();
        }

        let wakers = drain_wakers(&mut guard.wakers);
        (event, wakers)
    }

    /// Opens a new live subscription starting at the broker's current sequence cursor.
    pub(crate) fn subscribe(&self) -> SyncEventStream {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let subscriber_id = guard.next_subscriber_id;
        guard.next_subscriber_id = guard.next_subscriber_id.saturating_add(1);
        guard.active_subscribers = guard.active_subscribers.saturating_add(1);
        let next_cursor = guard.next_sequence;
        drop(guard);

        SyncEventStream::from_stream(BrokerStream {
            inner: Arc::clone(&self.inner),
            subscriber_id,
            next_cursor,
        })
    }

    /// Marks the broker closed and returns all registered wakers to notify immediately.
    pub(crate) fn close_locked(&self) -> Vec<Waker> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.closed = true;
        drain_wakers(&mut guard.wakers)
    }
}

pub(crate) fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

fn drain_wakers(wakers: &mut BTreeMap<u64, Waker>) -> Vec<Waker> {
    let mut drained = Vec::with_capacity(wakers.len());
    while let Some((_, waker)) = wakers.pop_first() {
        drained.push(waker);
    }
    drained
}

struct BrokerStream {
    inner: Arc<Mutex<BrokerState>>,
    subscriber_id: u64,
    next_cursor: u64,
}

impl AsyncSyncEventStream for BrokerStream {
    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<SyncEvent, StorageError>>> {
        let this = self.get_mut();
        let mut broker = this.inner.lock().unwrap_or_else(PoisonError::into_inner);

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

impl Drop for BrokerStream {
    fn drop(&mut self) {
        let mut broker = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = broker.wakers.remove(&self.subscriber_id);
        broker.active_subscribers = broker.active_subscribers.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_state_predicates_and_display_match_all_variants() {
        assert!(SyncState::Synced.is_synced());
        assert_eq!(SyncState::Synced.to_string(), "synced");

        assert!(SyncState::Syncing.is_syncing());
        assert_eq!(SyncState::Syncing.to_string(), "syncing");

        assert!(SyncState::Conflict.is_conflict());
        assert_eq!(SyncState::Conflict.to_string(), "conflict");

        assert!(SyncState::Offline.is_offline());
        assert_eq!(SyncState::Offline.to_string(), "offline");

        let err_state = SyncState::Error("quota exceeded".to_owned());
        assert!(err_state.is_error());
        assert_eq!(err_state.to_string(), "error: quota exceeded");
    }

    #[test]
    fn sync_event_builders_populate_workspace_and_opaque_fields() {
        let ws = WorkspaceId::new("ws_sync_01").unwrap();
        let blob_id = BlobId::new("blob_sync_01").unwrap();
        let conflict_blob = BlobId::new("blob_sync_01_conflict-20261203").unwrap();
        let v1 = VersionToken::from_revision(1);
        let v2 = VersionToken::from_revision(2);

        let detail =
            ConflictDetail::new(Some(v1), Some(v2.clone())).with_conflicting_blob_id(conflict_blob);
        let event = SyncEvent::for_blob(ws.clone(), blob_id.clone(), SyncState::Conflict, 7, 1_000)
            .with_version(v2.clone())
            .with_conflict(detail.clone());

        assert_eq!(event.workspace_id, ws);
        assert_eq!(event.blob_id, Some(blob_id.clone()));
        assert_eq!(event.address(), Some(BlobAddress::new(ws.clone(), blob_id)));
        assert_eq!(event.state, SyncState::Conflict);
        assert_eq!(event.version, Some(v2));
        assert_eq!(event.conflict, Some(detail));
        assert_eq!(event.sequence, 7);
        assert_eq!(event.timestamp_ms, 1_000);

        let ws_evt = SyncEvent::for_workspace(ws.clone(), SyncState::Offline, 8, 2_000);
        assert_eq!(ws_evt.workspace_id, ws);
        assert!(ws_evt.blob_id.is_none());
        assert!(ws_evt.address().is_none());
        assert!(ws_evt.state.is_offline());
        assert_eq!(ws_evt.sequence, 8);
    }
}
