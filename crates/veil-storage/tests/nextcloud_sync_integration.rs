//! End-to-end integration tests for [`NextcloudSyncBackend`] (Stories #62 & #26).
//!
//! Verifies:
//! - Workspace-partitioned folder mapping (`/Veil/<opaque-workspace-id>/<opaque-blob-id>`)
//!   and explicit shared folder mounting.
//! - Strict workspace isolation (unmounted org workspaces are never listed, watched, or read).
//! - Nextcloud Virtual Files (VFS) safety: `list_blobs` and watcher reconciliation NEVER
//!   open/hydrate dehydrated placeholders (verified on Unix via `chmod 000` + `.nextcloud`
//!   suffix placeholders).
//! - Atomic encrypted staging + rename writes with zero partial ciphertext or plaintext disk
//!   artifacts on both success and mid-stream failure.
//! - Continuous filesystem observation of remote updates, deletions, `.part` transfers, and
//!   Nextcloud conflict files (`*_conflict-*`).
//! - Clean `NextcloudWebDavHook` on-demand fetch extension seam for dehydrated VFS placeholders.

#![forbid(unsafe_code)]

use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tempfile::tempdir;
use tokio::sync::oneshot;
use tokio::time::timeout;
use veil_storage::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BlobAddress, BlobHydrationState, BlobId, BlobMetadata,
    BlobObject, BlobStream, BoxFuture, NEXTCLOUD_VEIL_ROOT_DIR, NEXTCLOUD_VFS_SUFFIX,
    NextcloudSyncBackend, NextcloudSyncConfig, NextcloudWebDavHook, NextcloudWebDavHookConfig,
    StorageBackend, StorageError, SyncEvent, SyncEventStream, VersionToken, WorkspaceId,
    WriteCondition,
};

async fn recv_matching_event(
    stream: &mut SyncEventStream,
    predicate: impl Fn(&SyncEvent) -> bool,
) -> Result<SyncEvent, String> {
    let deadline = Duration::from_secs(4);
    timeout(deadline, async {
        loop {
            match stream.next_event().await {
                Some(Ok(evt)) if predicate(&evt) => return Ok(evt),
                Some(Ok(_) | Err(StorageError::WatchLagged { .. })) => {}
                Some(Err(err)) => return Err(format!("unexpected watch error: {err}")),
                None => {
                    return Err("sync event stream closed before expected event arrived".to_owned());
                }
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for expected Nextcloud sync event".to_owned())?
}

struct MockWebDavHook {
    remote_blobs: Mutex<BTreeMap<BlobAddress, Vec<u8>>>,
    fetch_count: AtomicUsize,
}

impl MockWebDavHook {
    fn new() -> Self {
        Self {
            remote_blobs: Mutex::new(BTreeMap::new()),
            fetch_count: AtomicUsize::new(0),
        }
    }

    fn insert(&self, address: BlobAddress, ciphertext: Vec<u8>) {
        self.remote_blobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(address, ciphertext);
    }

    fn fetches(&self) -> usize {
        self.fetch_count.load(Ordering::SeqCst)
    }
}

impl NextcloudWebDavHook for MockWebDavHook {
    fn fetch_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        Box::pin(async move {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            let data = self
                .remote_blobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(address)
                .cloned()
                .ok_or_else(|| StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                })?;

            let meta = BlobMetadata {
                workspace_id: address.workspace_id.clone(),
                id: address.blob_id.clone(),
                size_bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
                version: VersionToken::new("webdav-etag-v1")?,
                updated_at_ms: 1_767_225_600_000,
                hydration: BlobHydrationState::Hydrated,
            };
            Ok(BlobObject::new(meta, BlobStream::from_bytes(data)))
        })
    }

    fn head_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<Option<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            let guard = self
                .remote_blobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Ok(guard.get(address).map(|data| BlobMetadata {
                workspace_id: address.workspace_id.clone(),
                id: address.blob_id.clone(),
                size_bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
                version: VersionToken::from_revision(1),
                updated_at_ms: 1_767_225_600_000,
                hydration: BlobHydrationState::Hydrated,
            }))
        })
    }
}

#[tokio::test]
async fn nextcloud_maps_workspaces_and_enforces_strict_mount_isolation() {
    let tmp = tempdir().unwrap();
    let config = NextcloudSyncConfig::from_nextcloud_root(tmp.path())
        .with_read_chunk_size(13)
        .with_webdav_config(NextcloudWebDavHookConfig::new(
            "http://127.0.0.1:8088/remote.php/dav/files/veil_dev",
        ));
    let driver = NextcloudSyncBackend::new(config).unwrap();
    let backend: Arc<dyn StorageBackend> = Arc::new(driver.clone());

    let ws_mounted = WorkspaceId::random();
    let ws_other_org = WorkspaceId::random();
    let ws_custom = WorkspaceId::random();

    // Populate an unmounted organization workspace directly on disk to confirm this client
    // never lists, syncs, or reads workspaces it did not explicitly mount.
    let unmounted_dir = tmp
        .path()
        .join(NEXTCLOUD_VEIL_ROOT_DIR)
        .join(ws_other_org.as_str());
    fs::create_dir_all(&unmounted_dir).unwrap();
    fs::write(unmounted_dir.join("blob_secret_org"), b"org-confidential").unwrap();

    assert!(matches!(
        backend.list_blobs(&ws_other_org).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend
            .get_blob(&BlobAddress::new(
                ws_other_org.clone(),
                BlobId::new("blob_secret_org").unwrap()
            ))
            .await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend.watch_sync_state(&ws_other_org).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));

    // Mount ws_mounted at default `/Veil/<ws_mounted>` and ws_custom at an explicit shared folder.
    backend.mount_workspace(&ws_mounted).await.unwrap();
    let custom_folder = tmp.path().join("SharedWithMe").join(ws_custom.as_str());
    driver
        .mount_workspace_at(ws_custom.clone(), &custom_folder)
        .unwrap();

    let expected_default_dir = tmp
        .path()
        .join(NEXTCLOUD_VEIL_ROOT_DIR)
        .join(ws_mounted.as_str());
    assert_eq!(
        driver.workspace_dir(&ws_mounted),
        Some(expected_default_dir.clone())
    );
    assert_eq!(
        driver.workspace_dir(&ws_custom),
        Some(custom_folder.clone())
    );

    let shared_blob_id = BlobId::new("blob_a0b1c2d3").unwrap();
    let addr_mounted = BlobAddress::new(ws_mounted.clone(), shared_blob_id.clone());
    let addr_custom = BlobAddress::new(ws_custom.clone(), shared_blob_id);

    let put_a = backend
        .put_blob_atomic(
            &addr_mounted,
            BlobStream::from_bytes(b"ciphertext-workspace-A-payload".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();
    let put_b = backend
        .put_blob_atomic(
            &addr_custom,
            BlobStream::from_bytes(b"ciphertext-workspace-B-payload".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    assert_eq!(put_a.content_type(), BLOB_CONTENT_TYPE);
    assert!(expected_default_dir.join("blob_a0b1c2d3").is_file());
    assert!(custom_folder.join("blob_a0b1c2d3").is_file());

    // Stream back in 13-byte chunks and verify exact isolation between workspaces.
    let (bytes_a, meta_a) = backend
        .get_blob(&addr_mounted)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let (bytes_b, meta_b) = backend
        .get_blob(&addr_custom)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(bytes_a, b"ciphertext-workspace-A-payload");
    assert_eq!(bytes_b, b"ciphertext-workspace-B-payload");
    assert_eq!(meta_a.version, put_a.version);
    assert_eq!(meta_b.version, put_b.version);

    // Unmounting ws_mounted closes its watchers without deleting persisted blobs on disk.
    let mut watcher = backend.watch_sync_state(&ws_mounted).await.unwrap();
    backend.unmount_workspace(&ws_mounted).await.unwrap();
    assert!(!backend.is_workspace_mounted(&ws_mounted).await.unwrap());
    assert!(watcher.next_event().await.is_none());
    assert!(expected_default_dir.join("blob_a0b1c2d3").is_file());

    // Re-mounting restores access seamlessly.
    backend.mount_workspace(&ws_mounted).await.unwrap();
    assert_eq!(backend.list_blobs(&ws_mounted).await.unwrap().len(), 1);
}

#[tokio::test]
async fn atomic_encrypted_writes_and_rollback_leave_zero_partial_or_staging_files() {
    let tmp = tempdir().unwrap();
    let driver =
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(tmp.path())).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    let blob_id = BlobId::new("blob_atomic_replace_01").unwrap();
    let addr = BlobAddress::new(ws.clone(), blob_id.clone());

    let v1 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v1-opaque-ciphertext-block".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    // Failing mid-stream write must NOT modify existing file AND must leave zero staging files.
    let broken_stream = BlobStream::from_fallible_chunks([
        Ok(b"partial-chunk-1-".to_vec()),
        Err(StorageError::StreamError(
            "simulated encryption abort".to_owned(),
        )),
    ]);
    let err = driver
        .put_blob_atomic(
            &addr,
            broken_stream,
            WriteCondition::if_match(v1.version.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        StorageError::StreamError("simulated encryption abort".to_owned())
    );

    let ws_dir = driver.workspace_dir(&ws).unwrap();
    let disk_entries: Vec<String> = fs::read_dir(&ws_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        disk_entries,
        vec!["blob_atomic_replace_01".to_owned()],
        "no `.veil-tmp-*` staging files or partial artifacts may remain on disk"
    );

    // Original v1 bytes remain 100% intact.
    let (bytes_after_fail, meta_after_fail) = driver
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(bytes_after_fail, b"v1-opaque-ciphertext-block");
    assert_eq!(meta_after_fail.version, v1.version);

    // Atomic replacement with SAME length must still advance VersionToken and reject stale CAS.
    let v2 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v2-opaque-ciphertext-block".to_vec()),
            WriteCondition::if_match(v1.version.clone()),
        )
        .await
        .unwrap();
    assert_ne!(v2.version, v1.version);

    let stale = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v3-stale-write".to_vec()),
            WriteCondition::if_match(v1.version),
        )
        .await
        .unwrap_err();
    assert!(stale.is_conflict());

    // Final disk inspection confirms strictly one opaque blob file and zero plaintext/temp files.
    let disk_entries_after: Vec<String> = fs::read_dir(&ws_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        disk_entries_after,
        vec!["blob_atomic_replace_01".to_owned()]
    );
}

#[tokio::test]
async fn vfs_placeholder_listing_and_reconcile_never_open_or_hydrate_files() {
    let tmp = tempdir().unwrap();
    let driver =
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(tmp.path())).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();
    let ws_dir = driver.workspace_dir(&ws).unwrap();

    // 1. Create a Nextcloud suffix-VFS dehydrated placeholder (`<blob_id>.nextcloud`).
    let vfs_blob_id = BlobId::new("blob_dehydrated_01").unwrap();
    let vfs_placeholder_path = ws_dir.join(format!("{vfs_blob_id}{NEXTCLOUD_VFS_SUFFIX}"));
    fs::write(&vfs_placeholder_path, b"vfs-stub-metadata").unwrap();

    // 2. Create a second blob and (on Unix) revoke ALL read permissions (`0o000`) so ANY
    // accidental `File::open()` call during `list_blobs` or `reconcile_workspace` fails with EACCES!
    let unreadable_blob_id = BlobId::new("blob_no_open_proof").unwrap();
    let unreadable_path = ws_dir.join(unreadable_blob_id.as_str());
    fs::write(&unreadable_path, b"ciphertext-never-opened-on-list").unwrap();

    // Also drop Nextcloud internal dotfiles/partials that MUST be ignored by `list_blobs`.
    fs::write(ws_dir.join(".sync_abc123.db"), b"sqlite").unwrap();
    fs::write(ws_dir.join(".owncloudsync.log"), b"log").unwrap();
    fs::write(ws_dir.join("blob_in_progress.part"), b"partial").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&vfs_placeholder_path, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&unreadable_path, fs::Permissions::from_mode(0o000)).unwrap();
    }

    // `list_blobs` and `reconcile_workspace` MUST succeed using metadata-only inspection
    // without ever opening either file!
    let listed = driver.list_blobs(&ws).await.unwrap();
    let _reconciled = driver.reconcile_workspace(&ws).unwrap();

    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, vfs_blob_id);
    assert_eq!(
        listed[0].hydration,
        BlobHydrationState::DehydratedPlaceholder
    );
    assert!(listed[0].is_dehydrated());

    assert_eq!(listed[1].id, unreadable_blob_id);
    assert_eq!(listed[1].hydration, BlobHydrationState::Hydrated);

    // Without a WebDAV hook, explicit `get_blob` on a `.nextcloud` placeholder returns BackendUnavailable
    // (never silently reading the stub file as ciphertext).
    let vfs_addr = BlobAddress::new(ws.clone(), vfs_blob_id.clone());
    assert!(matches!(
        driver.get_blob(&vfs_addr).await,
        Err(StorageError::BackendUnavailable(_))
    ));

    // Attach the optional NextcloudWebDavHook seam -> `get_blob` transparently fetches on demand!
    let hook = Arc::new(MockWebDavHook::new());
    hook.insert(vfs_addr.clone(), b"hydrated-via-webdav-ciphertext".to_vec());
    driver.set_webdav_hook(Some(Arc::clone(&hook) as Arc<dyn NextcloudWebDavHook>));

    let (hydrated_bytes, hydrated_meta) = driver
        .get_blob(&vfs_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(hydrated_bytes, b"hydrated-via-webdav-ciphertext");
    assert_eq!(hydrated_meta.hydration, BlobHydrationState::Hydrated);
    assert_eq!(hook.fetches(), 1);

    // Restoring permissions before TempDir cleanup on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&vfs_placeholder_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&unreadable_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Hydrated local file serves straight from disk with ZERO additional WebDAV calls!
    let local_addr = BlobAddress::new(ws, unreadable_blob_id);
    let (local_bytes, _) = driver
        .get_blob(&local_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(local_bytes, b"ciphertext-never-opened-on-list");
    assert_eq!(hook.fetches(), 1);
}

#[tokio::test]
async fn live_watcher_surfaces_remote_updates_conflicts_and_resolution_events() {
    let tmp = tempdir().unwrap();
    let driver =
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(tmp.path())).unwrap();
    let ws = WorkspaceId::random();
    let ws_other = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();
    driver.mount_workspace(&ws_other).await.unwrap();

    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();
    let mut other_watcher = driver.watch_sync_state(&ws_other).await.unwrap();

    let blob_id = BlobId::new("blob_doc_77").unwrap();
    let addr = BlobAddress::new(ws.clone(), blob_id.clone());
    let ws_dir = driver.workspace_dir(&ws).unwrap();

    // 1. Local atomic put emits Syncing -> Synced on `ws` only.
    let v1 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"local-encrypted-v1".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();
    let e_syncing = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&blob_id) && e.state.is_syncing()
    })
    .await
    .unwrap();
    assert_eq!(e_syncing.workspace_id, ws);
    let e_synced = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&blob_id) && e.state.is_synced()
    })
    .await
    .unwrap();
    assert_eq!(e_synced.version, Some(v1.version));
    assert!(other_watcher.try_next_event().is_none());

    // 2. Simulate Nextcloud sync daemon delivering a remote update for a new opaque blob.
    let remote_id = BlobId::new("blob_remote_peer_99").unwrap();
    fs::write(ws_dir.join(remote_id.as_str()), b"remote-peer-ciphertext").unwrap();
    let remote_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&remote_id) && e.state.is_synced() && e.version.is_some()
    })
    .await
    .unwrap();
    assert_eq!(remote_evt.workspace_id, ws);

    // 3. Simulate Nextcloud materializing a conflict file (`*_conflict-*`).
    let conflict_name = "blob_doc_77_conflict-20261203-104500";
    let conflict_id = BlobId::new(conflict_name).unwrap();
    fs::write(ws_dir.join(conflict_name), b"divergent-local-ciphertext").unwrap();

    let conflict_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&blob_id) && e.state.is_conflict()
    })
    .await
    .unwrap();
    assert_eq!(conflict_evt.workspace_id, ws);
    let detail = conflict_evt.conflict.expect("conflict detail populated");
    assert_eq!(detail.conflicting_blob_id, Some(conflict_id.clone()));

    // `list_conflicts` surfaces the conflict copy paired with the original opaque BlobId.
    let active_conflicts = driver.list_conflicts(&ws).unwrap();
    assert_eq!(active_conflicts.len(), 1);
    assert_eq!(active_conflicts[0].0, blob_id);
    assert_eq!(active_conflicts[0].1.id, conflict_id);

    // 4. Deleting the conflict copy resolves the conflict and transitions the original blob back to Synced.
    driver
        .delete_blob(&BlobAddress::new(ws.clone(), conflict_id), None)
        .await
        .unwrap();
    let resolved_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&blob_id) && e.state.is_synced()
    })
    .await
    .unwrap();
    assert_eq!(resolved_evt.workspace_id, ws);
    assert_eq!(driver.list_conflicts(&ws).unwrap(), Vec::new());

    // Workspace `ws_other` watcher never received a single event from `ws`!
    assert!(other_watcher.try_next_event().is_none());
}

#[tokio::test]
async fn watcher_handles_part_syncing_dehydrated_conflicts_and_offline_recovery() {
    let tmp = tempdir().unwrap();
    let config = NextcloudSyncConfig::from_nextcloud_root(tmp.path())
        .with_watch_interval(Duration::from_millis(20));
    let driver = NextcloudSyncBackend::new(config).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();
    let ws_dir = driver.workspace_dir(&ws).unwrap();
    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();

    // 1. Nextcloud `.part` transfer file emits transient Syncing without leaking into `list_blobs`.
    let incoming_id = BlobId::new("blob_incoming_stream").unwrap();
    let part_path = ws_dir.join("blob_incoming_stream.part");
    fs::write(&part_path, b"partial-remote-download").unwrap();

    let syncing_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&incoming_id) && e.state.is_syncing()
    })
    .await
    .unwrap();
    assert_eq!(syncing_evt.workspace_id, ws);
    assert_eq!(driver.list_blobs(&ws).await.unwrap(), Vec::new());

    // Finalizing the `.part` file into the opaque blob emits Synced.
    fs::rename(&part_path, ws_dir.join(incoming_id.as_str())).unwrap();
    let synced_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&incoming_id) && e.state.is_synced() && e.version.is_some()
    })
    .await
    .unwrap();
    assert_eq!(synced_evt.workspace_id, ws);

    // 2. Dehydrated conflict placeholder (`*_conflict-*.nextcloud`) surfaces Conflict without opening.
    let vfs_conflict_name = format!("blob_incoming_stream_conflict-20261203{NEXTCLOUD_VFS_SUFFIX}");
    let vfs_conflict_path = ws_dir.join(&vfs_conflict_name);
    fs::write(&vfs_conflict_path, b"dehydrated-conflict-stub").unwrap();
    let conflict_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&incoming_id) && e.state.is_conflict()
    })
    .await
    .unwrap();
    assert_eq!(
        conflict_evt
            .conflict
            .as_ref()
            .and_then(|c| c.conflicting_blob_id.as_ref())
            .map(BlobId::as_str),
        Some("blob_incoming_stream_conflict-20261203")
    );

    // 3. Removing the mounted workspace directory transitions watcher to Offline, and recreating recovers to Synced.
    fs::remove_dir_all(&ws_dir).unwrap();
    let offline_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.is_none() && e.state.is_offline()
    })
    .await
    .unwrap();
    assert_eq!(offline_evt.workspace_id, ws);
    assert!(matches!(
        driver.list_blobs(&ws).await,
        Err(StorageError::Offline(_))
    ));

    fs::create_dir_all(&ws_dir).unwrap();
    let recovered_evt =
        recv_matching_event(&mut watcher, |e| e.blob_id.is_none() && e.state.is_synced())
            .await
            .unwrap();
    assert_eq!(recovered_evt.workspace_id, ws);
    assert_eq!(driver.list_blobs(&ws).await.unwrap(), Vec::new());
}

struct GatedSecondChunkStream {
    first_chunk: Option<Vec<u8>>,
    second_chunk: Option<Vec<u8>>,
    first_sent: Option<oneshot::Sender<()>>,
    release_second: oneshot::Receiver<()>,
}

impl AsyncByteStream for GatedSecondChunkStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        if let Some(chunk) = self.first_chunk.take() {
            if let Some(tx) = self.first_sent.take() {
                let _ = tx.send(());
            }
            return Poll::Ready(Some(Ok(chunk)));
        }
        if self.second_chunk.is_none() {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.release_second).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(_) => Poll::Ready(self.second_chunk.take().map(Ok)),
        }
    }
}

#[tokio::test]
async fn unmount_mid_stream_aborts_put_blob_atomic_and_cleans_staging_file() {
    let tmp = tempdir().unwrap();
    let driver =
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(tmp.path())).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();
    let ws_dir = driver.workspace_dir(&ws).unwrap();

    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_unmount_race").unwrap());
    let (first_tx, first_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();

    let gated_stream = BlobStream::from_stream(GatedSecondChunkStream {
        first_chunk: Some(b"chunk-1-".to_vec()),
        second_chunk: Some(b"chunk-2".to_vec()),
        first_sent: Some(first_tx),
        release_second: release_rx,
    });

    let writer_driver = driver.clone();
    let writer_addr = addr.clone();
    let writer_task = tokio::spawn(async move {
        writer_driver
            .put_blob_atomic(&writer_addr, gated_stream, WriteCondition::if_not_exists())
            .await
    });

    // Wait until the first chunk is written into the staging file, then unmount the workspace.
    first_rx.await.unwrap();
    driver.unmount_workspace(&ws).await.unwrap();
    let _ = release_tx.send(());

    let put_err = writer_task.await.unwrap().unwrap_err();
    assert!(put_err.is_workspace_not_mounted());

    // Neither the target blob nor any `.veil-tmp-*` staging file may remain on disk.
    let remaining: Vec<String> = fs::read_dir(&ws_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining, Vec::<String>::new());
}

#[tokio::test]
async fn concurrent_idempotent_mounts_preserve_active_watcher_and_delete_cleans_vfs_stub() {
    let tmp = tempdir().unwrap();
    let driver =
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(tmp.path())).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();
    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();

    // Fire concurrent idempotent `mount_workspace` calls for the same workspace.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let d = driver.clone();
        let w = ws.clone();
        handles.push(tokio::spawn(async move { d.mount_workspace(&w).await }));
    }
    for handle in handles {
        handle.await.unwrap().unwrap();
    }

    // Active watcher must still be alive and receive subsequent blob events.
    let blob_id = BlobId::new("blob_coexisting_stub").unwrap();
    let addr = BlobAddress::new(ws.clone(), blob_id.clone());
    let ws_dir = driver.workspace_dir(&ws).unwrap();
    driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"hydrated-payload".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();
    let evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&blob_id) && e.state.is_synced()
    })
    .await
    .unwrap();
    assert_eq!(evt.workspace_id, ws);

    // Simulate a transiently coexisting `.nextcloud` stub alongside the hydrated blob.
    let vfs_stub = ws_dir.join(format!("{blob_id}{NEXTCLOUD_VFS_SUFFIX}"));
    fs::write(&vfs_stub, b"stale-vfs-stub").unwrap();

    driver.delete_blob(&addr, None).await.unwrap();
    assert!(!vfs_stub.exists());
    assert_eq!(driver.list_blobs(&ws).await.unwrap(), Vec::new());
    let _ = driver.reconcile_workspace(&ws).unwrap();
    assert_eq!(driver.list_blobs(&ws).await.unwrap(), Vec::new());
}

#[tokio::test]
async fn aborted_part_transfer_clears_syncing_and_non_opaque_conflicts_surface_without_loss() {
    let tmp = tempdir().unwrap();
    let config = NextcloudSyncConfig::from_nextcloud_root(tmp.path())
        .with_watch_interval(Duration::from_millis(20));
    let driver = NextcloudSyncBackend::new(config).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();
    let ws_dir = driver.workspace_dir(&ws).unwrap();
    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();

    // 1. Aborted `.part` transfer: appears (Syncing) then disappears without creating target blob (Synced).
    let aborted_id = BlobId::new("blob_aborted_download").unwrap();
    let part_path = ws_dir.join("blob_aborted_download.part");
    fs::write(&part_path, b"partial-bytes").unwrap();
    let _ = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&aborted_id) && e.state.is_syncing()
    })
    .await
    .unwrap();

    fs::remove_file(&part_path).unwrap();
    let cleared_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&aborted_id) && e.state.is_synced() && e.version.is_none()
    })
    .await
    .unwrap();
    assert_eq!(cleared_evt.workspace_id, ws);

    // 2. Real-world non-alphanumeric Nextcloud conflict filenames (spaces, parens, dots) still
    // surface `SyncState::Conflict` on the target opaque BlobId and recover when removed.
    let orig_id = BlobId::new("blob_target_88").unwrap();
    let orig_addr = BlobAddress::new(ws.clone(), orig_id.clone());
    driver
        .put_blob_atomic(
            &orig_addr,
            BlobStream::from_bytes(b"canonical-blob".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();
    let _ = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&orig_id) && e.state.is_synced()
    })
    .await
    .unwrap();

    let non_opaque_conflict = ws_dir.join("blob_target_88_conflict-20261203-alice.smith (2)");
    fs::write(&non_opaque_conflict, b"divergent-copy").unwrap();
    let conflict_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&orig_id) && e.state.is_conflict()
    })
    .await
    .unwrap();
    assert_eq!(conflict_evt.workspace_id, ws);

    fs::remove_file(&non_opaque_conflict).unwrap();
    let resolved_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.as_ref() == Some(&orig_id) && e.state.is_synced()
    })
    .await
    .unwrap();
    assert_eq!(resolved_evt.workspace_id, ws);
}

#[tokio::test]
async fn concurrent_puts_and_reconcile_emit_no_phantom_deletions_or_regressions() {
    let tmp = tempdir().unwrap();
    let config = NextcloudSyncConfig::from_nextcloud_root(tmp.path())
        .with_watch_interval(Duration::from_millis(5));
    let driver = NextcloudSyncBackend::new(config).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();
    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();

    let blob_id = BlobId::new("blob_serialized_snapshot").unwrap();
    let addr = BlobAddress::new(ws.clone(), blob_id.clone());

    let reconciler_driver = driver.clone();
    let reconciler_ws = ws.clone();
    let reconciler = tokio::spawn(async move {
        for _ in 0..40 {
            let _ = reconciler_driver.reconcile_workspace(&reconciler_ws);
            tokio::task::yield_now().await;
        }
    });

    for rev in 0_u32..15 {
        let payload = format!("revision-{rev:04}-payload").into_bytes();
        driver
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(payload),
                WriteCondition::any(),
            )
            .await
            .unwrap();
    }
    reconciler.await.unwrap();

    // Drain all queued events and confirm zero phantom deletions (`Synced, version: None`) occurred.
    while let Some(evt_res) = watcher.try_next_event() {
        let evt = evt_res.unwrap();
        if evt.blob_id.as_ref() == Some(&blob_id) && evt.state.is_synced() {
            assert!(
                evt.version.is_some(),
                "unexpected phantom deletion event during concurrent put + reconcile: {evt:?}"
            );
        }
    }
}
