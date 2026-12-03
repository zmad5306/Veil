//! Async integration tests exercising the public `veil_storage` contract end-to-end.

#![forbid(unsafe_code)]

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::Wake;
use std::thread;
use std::time::{Duration, Instant};

use veil_storage::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BlobId, BlobStream, ConflictDetail, InMemoryBlobStore,
    MockConfig, StorageBackend, StorageError, SyncState, VersionToken, WriteCondition,
};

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
    block_on_timeout(future, Duration::from_secs(5))
}

fn block_on_timeout<F: Future>(future: F, timeout: Duration) -> F::Output {
    let waker_state = Arc::new(ThreadWaker {
        ready: Mutex::new(false),
        condvar: Condvar::new(),
    });
    let waker = Waker::from(Arc::clone(&waker_state));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    let deadline = Instant::now() + timeout;

    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => {
                let mut ready = waker_state
                    .ready
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                while !*ready {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    assert!(
                        !remaining.is_zero(),
                        "async test future timed out after {timeout:?}"
                    );
                    let (guard, wait_res) = waker_state
                        .condvar
                        .wait_timeout(ready, remaining)
                        .unwrap_or_else(PoisonError::into_inner);
                    ready = guard;
                    assert!(
                        !wait_res.timed_out() || *ready,
                        "async test future timed out waiting for waker notification"
                    );
                }
                *ready = false;
            }
        }
    }
}

struct RepeatingByteStream {
    remaining_chunks: usize,
    chunk_byte: u8,
    chunk_len: usize,
}

impl AsyncByteStream for RepeatingByteStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        if self.remaining_chunks == 0 {
            return Poll::Ready(None);
        }
        self.remaining_chunks -= 1;
        Poll::Ready(Some(Ok(vec![self.chunk_byte; self.chunk_len])))
    }
}

#[test]
fn dyn_trait_object_crud_and_multi_chunk_streaming() {
    block_on(async {
        let mock = InMemoryBlobStore::with_read_chunk_size(7);
        let backend: Arc<dyn StorageBackend> = Arc::new(mock.clone());

        let id_b = BlobId::new("blob_b").unwrap();
        let id_a = BlobId::new("blob_a").unwrap();
        let id_empty = BlobId::new("blob_empty").unwrap();

        let payload: Vec<u8> = (0_u8..64).collect();
        let put_meta = backend
            .put_blob_atomic(
                &id_b,
                BlobStream::from_bytes_chunked(&payload, 11),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();
        assert_eq!(put_meta.size_bytes, 64);
        assert_eq!(put_meta.content_type(), BLOB_CONTENT_TYPE);
        assert_eq!(put_meta.version, VersionToken::from_revision(1));

        // Upload via custom AsyncByteStream implementation.
        let custom_stream = BlobStream::from_stream(RepeatingByteStream {
            remaining_chunks: 4,
            chunk_byte: 0xAA,
            chunk_len: 8,
        });
        assert_eq!(custom_stream.content_type(), BLOB_CONTENT_TYPE);
        let meta_a = backend
            .put_blob_atomic(&id_a, custom_stream, WriteCondition::if_not_exists())
            .await
            .unwrap();
        assert_eq!(meta_a.size_bytes, 32);

        // Empty 0-byte blob is valid ciphertext framing boundary.
        let meta_empty = backend
            .put_blob_atomic(
                &id_empty,
                BlobStream::empty(),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();
        assert_eq!(meta_empty.size_bytes, 0);

        // Read back in 7-byte chunks and verify exact reassembly.
        let obj = backend.get_blob(&id_b).await.unwrap();
        assert_eq!(obj.content_type(), BLOB_CONTENT_TYPE);
        let (mut stream, fetched_meta) = obj.into_parts();
        assert_eq!(fetched_meta, put_meta);

        let mut chunks = Vec::new();
        let mut reassembled = Vec::new();
        while let Some(chunk) = stream.next_chunk().await {
            let chunk = chunk.unwrap();
            assert!(chunk.len() <= 7);
            chunks.push(chunk.len());
            reassembled.extend_from_slice(&chunk);
        }
        assert_eq!(reassembled, payload);
        assert_eq!(chunks.len(), 10); // 9 chunks of 7 + 1 chunk of 1

        // `list_blobs` returns deterministic ascending BlobId order regardless of insertion order.
        let listed = backend.list_blobs().await.unwrap();
        let listed_ids: Vec<&str> = listed.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(listed_ids, vec!["blob_a", "blob_b", "blob_empty"]);
    });
}

#[test]
fn optimistic_concurrency_matrix_for_put_and_delete() {
    block_on(async {
        let store = InMemoryBlobStore::new();
        let id = BlobId::new("cas_blob_01").unwrap();
        let bogus_v1 = VersionToken::from_revision(1);

        // IfMatch on missing blob -> Conflict (actual = None).
        let err = store
            .put_blob_atomic(
                &id,
                BlobStream::from_bytes(b"first".to_vec()),
                WriteCondition::if_match(bogus_v1.clone()),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            StorageError::Conflict {
                blob_id: "cas_blob_01".to_owned(),
                expected: Some("v1".to_owned()),
                actual: None,
            }
        );
        assert!(store.is_empty());

        // IfNotExists creates v1.
        let v1 = store
            .put_blob_atomic(
                &id,
                BlobStream::from_bytes(b"v1-bytes".to_vec()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();
        assert_eq!(v1.version, VersionToken::from_revision(1));

        // Second IfNotExists fails with Conflict (expected = None, actual = Some("v1")).
        let err = store
            .put_blob_atomic(
                &id,
                BlobStream::from_bytes(b"duplicate".to_vec()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            StorageError::Conflict {
                blob_id: "cas_blob_01".to_owned(),
                expected: None,
                actual: Some("v1".to_owned()),
            }
        );

        // Unconditional WriteCondition::Any advances to v2.
        let v2 = store
            .put_blob_atomic(
                &id,
                BlobStream::from_bytes(b"v2-bytes".to_vec()),
                WriteCondition::any(),
            )
            .await
            .unwrap();
        assert_eq!(v2.version, VersionToken::from_revision(2));

        // Delete with stale v1 fails with Conflict and keeps blob intact.
        let del_conflict = store.delete_blob(&id, Some(&v1.version)).await.unwrap_err();
        assert_eq!(
            del_conflict,
            StorageError::Conflict {
                blob_id: "cas_blob_01".to_owned(),
                expected: Some("v1".to_owned()),
                actual: Some("v2".to_owned()),
            }
        );
        assert_eq!(store.len(), 1);

        // Delete with matching v2 succeeds.
        store.delete_blob(&id, Some(&v2.version)).await.unwrap();
        assert!(store.is_empty());

        // Deleting absent blob returns NotFound (both with and without expected_version).
        assert!(matches!(
            store.delete_blob(&id, None).await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_blob(&id, Some(&v2.version)).await,
            Err(StorageError::NotFound(_))
        ));
    });
}

#[test]
fn atomic_create_rollback_leaves_no_partial_blob_or_false_sync_events() {
    block_on(async {
        let store = InMemoryBlobStore::new();
        let mut watcher = store.watch_sync_state().await.unwrap();
        let id = BlobId::new("brand_new_atomic").unwrap();

        let failing_stream = BlobStream::from_fallible_chunks([
            Ok(b"first-ciphertext-chunk".to_vec()),
            Err(StorageError::StreamError(
                "client aborted encryption".to_owned(),
            )),
        ]);

        let err = store
            .put_blob_atomic(&id, failing_stream, WriteCondition::if_not_exists())
            .await
            .unwrap_err();
        assert_eq!(
            err,
            StorageError::StreamError("client aborted encryption".to_owned())
        );

        // Blob must not exist and no Syncing/Synced events should have been emitted.
        assert!(matches!(
            store.get_blob(&id).await,
            Err(StorageError::NotFound(_))
        ));
        assert!(watcher.try_next_event().is_none());
    });
}

#[test]
fn live_cross_thread_watch_sync_state_wakes_multiple_subscribers_and_closes_cleanly() {
    let store = InMemoryBlobStore::new();
    let mut sub_a = block_on(store.watch_sync_state()).unwrap();
    let mut sub_b = block_on(store.watch_sync_state()).unwrap();

    let id = BlobId::new("live_watched_blob").unwrap();
    let producer_store = store.clone();
    let producer_id = id.clone();

    let producer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        block_on(async {
            let meta = producer_store
                .put_blob_atomic(
                    &producer_id,
                    BlobStream::from_bytes(b"live-cipher".to_vec()),
                    WriteCondition::if_not_exists(),
                )
                .await
                .unwrap();
            producer_store.emit_sync_event(
                Some(producer_id.clone()),
                SyncState::Error("transient 502".to_owned()),
                Some(meta.version.clone()),
            );
            producer_store.emit_sync_event(
                Some(producer_id),
                SyncState::Synced,
                Some(meta.version),
            );
        });
        producer_store.close_watchers();
    });

    let collector_a = thread::spawn(move || {
        block_on(async move {
            let mut events = Vec::new();
            while let Some(item) = sub_a.next_event().await {
                events.push(item.unwrap());
            }
            events
        })
    });

    let collector_b = thread::spawn(move || {
        block_on(async move {
            let mut events = Vec::new();
            while let Some(item) = sub_b.next_event().await {
                events.push(item.unwrap());
            }
            events
        })
    });

    producer.join().unwrap();
    let events_a = collector_a.join().unwrap();
    let events_b = collector_b.join().unwrap();

    assert_eq!(events_a, events_b);
    let states: Vec<SyncState> = events_a.iter().map(|e| e.state.clone()).collect();
    assert_eq!(
        states,
        vec![
            SyncState::Syncing,
            SyncState::Synced,
            SyncState::Error("transient 502".to_owned()),
            SyncState::Synced,
        ]
    );

    // Sequence numbers are strictly monotonic 1..=4.
    let seqs: Vec<u64> = events_a.iter().map(|e| e.sequence).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4]);
}

#[test]
fn slow_watcher_receives_watch_lagged_error_and_resumes_cleanly() {
    block_on(async {
        let store = InMemoryBlobStore::with_event_capacity(2);
        let mut slow_watcher = store.watch_sync_state().await.unwrap();
        let id = BlobId::new("lagged_blob").unwrap();

        // Emit 5 events into a capacity-2 ring buffer without polling.
        for i in 1_u64..=5 {
            store.emit_sync_event(
                Some(id.clone()),
                SyncState::Synced,
                Some(VersionToken::from_revision(i)),
            );
        }

        // First poll reports exact number of dropped events (events 1, 2, 3 skipped; 4, 5 retained).
        let lag_err = slow_watcher.next_event().await.unwrap().unwrap_err();
        assert_eq!(lag_err, StorageError::WatchLagged { skipped: 3 });
        assert!(lag_err.is_retryable());

        // Subsequent polls deliver surviving events 4 and 5 cleanly.
        let evt4 = slow_watcher.next_event().await.unwrap().unwrap();
        assert_eq!(evt4.sequence, 4);
        assert_eq!(evt4.version, Some(VersionToken::from_revision(4)));

        let evt5 = slow_watcher.next_event().await.unwrap().unwrap();
        assert_eq!(evt5.sequence, 5);
        assert_eq!(evt5.version, Some(VersionToken::from_revision(5)));

        assert!(slow_watcher.try_next_event().is_none());
    });
}

#[test]
fn end_to_end_conflict_detection_and_resolution_workflow() {
    block_on(async {
        let store = InMemoryBlobStore::new();
        let mut watcher = store.watch_sync_state().await.unwrap();
        let doc_id = BlobId::new("doc_opaque_42").unwrap();
        let sibling_id = BlobId::new("doc_opaque_42_conflict_copy").unwrap();

        // 1. Local client creates v1.
        let local_v1 = store
            .put_blob_atomic(
                &doc_id,
                BlobStream::from_bytes(b"encrypted-v1-local".to_vec()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();
        let _ = watcher.next_event().await; // Syncing
        let _ = watcher.next_event().await; // Synced (v1)

        // 2. Remote peer diverges -> backend surfaces Conflict with opaque sibling artifact.
        let (remote_v2, _) = store
            .simulate_conflict(
                &doc_id,
                b"encrypted-v2-remote".to_vec(),
                Some(sibling_id.clone()),
            )
            .unwrap();
        let conflict_evt = watcher.next_event().await.unwrap().unwrap();
        assert_eq!(conflict_evt.state, SyncState::Conflict);
        assert_eq!(
            conflict_evt.conflict,
            Some(
                ConflictDetail::new(
                    Some(local_v1.version.clone()),
                    Some(remote_v2.version.clone())
                )
                .with_conflicting_blob_id(sibling_id.clone())
            )
        );

        // 3. Stale local save using cached v1 is rejected with Conflict.
        let stale_err = store
            .put_blob_atomic(
                &doc_id,
                BlobStream::from_bytes(b"encrypted-stale-save".to_vec()),
                WriteCondition::if_match(local_v1.version),
            )
            .await
            .unwrap_err();
        assert!(stale_err.is_conflict());
        let stale_evt = watcher.next_event().await.unwrap().unwrap();
        assert_eq!(stale_evt.state, SyncState::Conflict);

        // 4. Client reads both remote v2 and sibling copy, merges/re-encrypts, and commits against v2.
        let (remote_bytes, _) = store
            .get_blob(&doc_id)
            .await
            .unwrap()
            .into_bytes()
            .await
            .unwrap();
        let (sibling_bytes, sibling_meta) = store
            .get_blob(&sibling_id)
            .await
            .unwrap()
            .into_bytes()
            .await
            .unwrap();
        assert_eq!(remote_bytes, b"encrypted-v2-remote");
        assert_eq!(sibling_bytes, b"encrypted-v1-local");

        let resolved_v3 = store
            .put_blob_atomic(
                &doc_id,
                BlobStream::from_bytes(b"encrypted-v3-merged".to_vec()),
                WriteCondition::if_match(remote_v2.version),
            )
            .await
            .unwrap();
        assert_eq!(resolved_v3.version, VersionToken::from_revision(3));
        assert_eq!(store.blob_sync_state(&doc_id), Some(SyncState::Synced));

        // 5. Clean up conflict sibling using optimistic concurrency.
        store
            .delete_blob(&sibling_id, Some(&sibling_meta.version))
            .await
            .unwrap();
        assert_eq!(store.list_blobs().await.unwrap().len(), 1);
    });
}

#[test]
fn fault_injection_offline_recovery_and_manual_clock_control() {
    block_on(async {
        let config = MockConfig {
            event_capacity: 16,
            read_chunk_size: None,
            auto_sync_events: false,
            initial_timestamp_ms: 10_000,
            clock_step_ms: 0,
        };
        let store = InMemoryBlobStore::with_config(&config);
        let id = BlobId::new("deterministic_ts_blob").unwrap();

        // Start offline; watcher subscription still succeeds so client can observe recovery.
        store.set_offline(true);
        let mut watcher = store.watch_sync_state().await.unwrap();
        assert!(matches!(
            store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"blocked".to_vec()),
                    WriteCondition::any()
                )
                .await,
            Err(StorageError::Offline(_))
        ));

        // Bring back online -> watcher observes Synced.
        store.set_clock_ms(25_000);
        let recovered = store.set_offline(false);
        assert_eq!(recovered.timestamp_ms, 25_000);
        assert_eq!(watcher.next_event().await.unwrap().unwrap(), recovered);

        // Enqueue transient faults (FIFO) and verify deterministic consumption.
        store.enqueue_fault(StorageError::BackendUnavailable(
            "503 maintenance".to_owned(),
        ));
        store.enqueue_fault(StorageError::Io("ephemeral reset".to_owned()));

        assert_eq!(
            store.list_blobs().await.unwrap_err(),
            StorageError::BackendUnavailable("503 maintenance".to_owned())
        );
        assert_eq!(
            store.watch_sync_state().await.unwrap_err(),
            StorageError::Io("ephemeral reset".to_owned())
        );

        // Once faults drain, normal operations succeed with manual deterministic clock.
        assert_eq!(store.advance_clock_ms(5_000), 30_000);
        assert_eq!(store.now_ms(), 30_000);
        let meta = store
            .put_blob_atomic(
                &id,
                BlobStream::from_bytes(b"manual-event-mode".to_vec()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();
        assert_eq!(meta.updated_at_ms, 30_000);

        // With `auto_sync_events: false`, mutations do not emit automatic events.
        assert!(watcher.try_next_event().is_none());

        // Remote update still emits explicit Synced event, and remote delete removes blob.
        let remote_meta = store.simulate_remote_put(id.clone(), b"peer-update".to_vec());
        assert_eq!(remote_meta.version, VersionToken::from_revision(2));
        let remote_evt = watcher.next_event().await.unwrap().unwrap();
        assert_eq!(remote_evt.state, SyncState::Synced);
        assert_eq!(remote_evt.version, Some(remote_meta.version));

        store.simulate_remote_delete(&id).unwrap();
        let del_evt = watcher.next_event().await.unwrap().unwrap();
        assert_eq!(del_evt.state, SyncState::Synced);
        assert_eq!(del_evt.version, None);
        assert!(store.is_empty());

        // clear_faults removes queued errors cleanly.
        store.enqueue_fault(StorageError::BackendUnavailable(
            "should be cleared".to_owned(),
        ));
        store.clear_faults();
        assert_eq!(store.list_blobs().await.unwrap(), Vec::new());
    });
}

#[test]
fn bounded_blob_object_read_aborts_when_stream_exceeds_limit() {
    block_on(async {
        let store = InMemoryBlobStore::with_read_chunk_size(8);
        let id = BlobId::new("bounded_blob_01").unwrap();
        let payload: Vec<u8> = (0_u8..32).collect();

        store
            .put_blob_atomic(
                &id,
                BlobStream::from_bytes(payload.clone()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();

        // Exact limit succeeds and preserves metadata.
        let (bytes, meta) = store
            .get_blob(&id)
            .await
            .unwrap()
            .into_bytes_bounded(32)
            .await
            .unwrap();
        assert_eq!(bytes, payload);
        assert_eq!(meta.size_bytes, 32);

        // One byte smaller aborts immediately with StreamError.
        let err = store
            .get_blob(&id)
            .await
            .unwrap()
            .into_bytes_bounded(31)
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::StreamError(msg) if msg.contains("31")));
    });
}

#[test]
fn concurrent_offline_toggle_enforces_consistent_read_and_list_errors() {
    let store = InMemoryBlobStore::new();
    let id = BlobId::new("offline_race_blob").unwrap();

    block_on(async {
        store
            .put_blob_atomic(
                &id,
                BlobStream::from_bytes(b"stable-ciphertext".to_vec()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();
    });

    // While strictly offline, all four CRUD operations must reject with StorageError::Offline.
    store.set_offline(true);
    block_on(async {
        assert!(matches!(
            store.get_blob(&id).await,
            Err(StorageError::Offline(_))
        ));
        assert!(matches!(
            store.list_blobs().await,
            Err(StorageError::Offline(_))
        ));
        assert!(matches!(
            store
                .put_blob_atomic(
                    &id,
                    BlobStream::from_bytes(b"x".to_vec()),
                    WriteCondition::any()
                )
                .await,
            Err(StorageError::Offline(_))
        ));
        assert!(matches!(
            store.delete_blob(&id, None).await,
            Err(StorageError::Offline(_))
        ));
    });

    // Concurrent online/offline toggling alongside get_blob and list_blobs yields only valid outcomes.
    let toggler_store = store.clone();
    let reader_store = store.clone();
    let reader_id = id.clone();

    let toggler = thread::spawn(move || {
        for i in 0..100 {
            toggler_store.set_offline(i % 2 == 0);
        }
        toggler_store.set_offline(false);
    });

    let reader = thread::spawn(move || {
        block_on(async move {
            for _ in 0..100 {
                match reader_store.get_blob(&reader_id).await {
                    Ok(obj) => {
                        let (bytes, _) = obj.into_bytes_bounded(64).await.unwrap();
                        assert_eq!(bytes, b"stable-ciphertext");
                    }
                    Err(StorageError::Offline(_)) => {}
                    Err(other) => panic!("unexpected error during concurrent get_blob: {other}"),
                }

                match reader_store.list_blobs().await {
                    Ok(list) => assert_eq!(list.len(), 1),
                    Err(StorageError::Offline(_)) => {}
                    Err(other) => panic!("unexpected error during concurrent list_blobs: {other}"),
                }
            }
        });
    });

    toggler.join().unwrap();
    reader.join().unwrap();
    assert!(!store.is_offline());
}
